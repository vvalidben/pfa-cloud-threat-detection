"""Offline tests of the threat-intelligence adapter (Sprint 9, docs/threat-intelligence.md).

No network: the provider is a fake transport serving the SYNTHETIC responses of
fixtures/abuseipdb-responses.json (the same file the e2e stub serves); the alerts of
fixtures/alerts.json are real alerts from the lab SIEM.
"""
from __future__ import annotations

import ast
import collections
import importlib.util
import json
import re
import socket
import urllib.parse
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
NOW = 1797854400.0  # 2026-12-21T12:00:00Z
KEY = "fixture-key-not-a-secret-7f3a"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ti = _load("pfa_threatintel", ROOT / "config" / "threat-intel" / "custom-pfa-threatintel.py")
stub = _load("pfa_ti_stub", HERE / "stub_abuseipdb.py")
RESPONSES = json.loads((HERE / "fixtures" / "abuseipdb-responses.json").read_text(encoding="utf-8"))["responses"]
REAL_ALERTS = json.loads((HERE / "fixtures" / "alerts.json").read_text(encoding="utf-8"))["alerts"]


class FakeProvider:
    """Transport double: serves the fixture entry for the requested IP and counts requests."""

    def __init__(self) -> None:
        self.calls: collections.Counter = collections.Counter()
        self.fail_with: dict[str, Exception] = {}
        self.keys: set[str] = set()

    def __call__(self, url: str, headers: dict, timeout: float):
        ip = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["ipAddress"][0]
        self.calls[ip] += 1
        self.keys.add(headers.get("Key", ""))
        if ip in self.fail_with:
            raise self.fail_with[ip]
        status, hdrs, raw = stub.render(RESPONSES[ip], NOW)
        return status, {k.lower(): v for k, v in hdrs.items()}, raw


def cfg_for(fixture: bool = True, **over) -> dict:
    cfg = ti.load_config(str(ROOT / "config" / "threat-intel" / "threat-intel.json"))
    if fixture:
        cfg["api"]["base_url"] = "http://127.0.0.1:18089/api/v2"
    for k, v in over.items():
        cfg[k] = v
    return cfg


@pytest.fixture
def env():
    cfg = cfg_for()
    provider = FakeProvider()
    client = ti.AbuseIPDB(cfg, KEY, transport=provider, sleep=lambda _s: None)
    store = ti.Store(":memory:")
    return cfg, provider, client, store


def alert(ip: str, rule_id: str = "101220", field: str = "dest_ip", agent: dict | None = None, groups=None) -> dict:
    return {"id": f"1766318352.{rule_id}", "timestamp": "2026-12-21T12:00:00.000+0000",
            "rule": {"id": rule_id, "level": 10, "description": "DET-22 test", "groups": groups or ["pfa_det"], "mitre": {"id": ["T1071"]}},
            "agent": agent or {"id": "002", "name": "vm-web", "ip": "10.10.10.20"},
            "data": {field: ip, "src_ip": "10.10.10.20"}}


def statuses(events):
    return [e["threat_intel"]["status"] for e in events]


# ------------------------------------------------------------------ configuration and wiring
def test_settings_hold_no_secret_and_use_https():
    raw = (ROOT / "config" / "threat-intel" / "threat-intel.json").read_text(encoding="utf-8")
    cfg = json.loads(raw)
    assert cfg["api"]["base_url"].startswith("https://")
    assert not re.search(r'"(api_?key|key|token|secret)"\s*:', raw, re.I)
    assert "pfa_threat_intel" in cfg["skip"]["rule_groups"]


def test_ossec_conf_wires_the_integration_without_key_and_without_active_response():
    conf = (ROOT / "config" / "siem" / "wazuh" / "ossec.conf").read_text(encoding="utf-8")
    block = re.search(r"<integration>\s*<name>custom-pfa-threatintel</name>.*?</integration>", conf, re.S)
    assert block, "integration block missing"
    assert "<api_key>" not in block.group(0) and "<hook_url>" not in block.group(0)
    assert "<active-response>" not in re.sub(r"<!--.*?-->", "", conf, flags=re.S), "an external score must never block anything"


def test_every_threat_intel_rule_is_excluded_from_enrichment():
    """Loop guard: alerts the integration itself produced must carry the skipped group."""
    for path in (ROOT / "config/siem/wazuh/rules/pfa_ingestion_rules.xml", ROOT / "detections/rules/wazuh/DET-18.xml"):
        text = path.read_text(encoding="utf-8")
        for rid in re.findall(r'<rule id="(10017\d|10118\d)"', text):
            body = text.split(f'<rule id="{rid}"', 1)[1].split("</rule>", 1)[0]
            in_group = "pfa_threat_intel" in body or ("DET-18" in path.name and 'group name="pfa_det,det_18,pfa_threat_intel,"' in text)
            assert in_group, rid


def test_adapter_runs_on_the_managers_python_310():
    source = (ROOT / "config" / "threat-intel" / "custom-pfa-threatintel.py").read_text(encoding="utf-8")
    ast.parse(source, feature_version=(3, 10))
    imports = {n.names[0].name.split(".")[0] for n in ast.walk(ast.parse(source)) if isinstance(n, ast.Import)}
    imports |= {n.module.split(".")[0] for n in ast.walk(ast.parse(source)) if isinstance(n, ast.ImportFrom) and n.module}
    assert imports <= {"__future__", "datetime", "ipaddress", "json", "os", "socket", "sqlite3", "ssl", "sys", "time", "urllib", "certifi"}


# ------------------------------------------------------------------ what may be sent
@pytest.mark.parametrize("value,reason", [
    ("10.10.10.20", "not public"), ("10.42.0.1", "not public"), ("192.168.1.5", "not public"), ("100.64.0.9", "not public"),
    ("127.0.0.1", "not routable"), ("169.254.10.1", "not routable"), ("228.139.46.252", "not routable"),
    ("240.0.0.1", "not routable"), ("0.0.0.0", "not routable"), ("fe80::1", "not routable"),
    ("203.0.113.10", "not public"), ("2001:db8::5", "not public"),
    ("9.9.9.9", "known good"), ("1.1.1.1", "known good"),
    ("cloudformation.amazonaws.com", "not an IP"), ("10.42.0.1:9000", "not an IP"), ("", "not an IP"),
])
def test_never_sent_in_production(value, reason):
    assert ti.eligible(value, cfg_for(fixture=False)) == (None, reason)


def test_public_addresses_are_eligible_and_normalised():
    cfg = cfg_for(fixture=False)
    assert ti.eligible("8.8.4.4", cfg) == ("8.8.4.4", "")
    assert ti.eligible("::ffff:8.8.4.4", cfg) == ("8.8.4.4", "")
    assert ti.eligible(" 2606:4700:4700::1001 ", cfg) == ("2606:4700:4700::1001", "")


def test_documentation_ranges_only_reach_the_loopback_fixture():
    assert ti.eligible("203.0.113.66", cfg_for(fixture=True)) == ("203.0.113.66", "")
    assert ti.eligible("203.0.113.66", cfg_for(fixture=False))[0] is None


@pytest.mark.parametrize("case", REAL_ALERTS, ids=lambda c: c["name"])
def test_real_lab_alerts_send_nothing_in_production(case):
    cfg = cfg_for(fixture=False)
    assert ti.skip_reason(case["alert"], cfg) or ti.indicators(case["alert"], cfg) == []


def test_real_egress_alert_is_enriched_with_the_fixture_provider():
    case = next(c for c in REAL_ALERTS if c["name"] == "suricata-egress-doc-ip")
    assert ti.indicators(case["alert"], cfg_for()) == [{"type": "ip", "value": "203.0.113.10", "role": "destination", "field": "data.dest_ip"}]


def test_flaws_replay_and_own_events_are_skipped():
    cfg = cfg_for()
    flaws = next(c for c in REAL_ALERTS if c["name"] == "cloudtrail-flaws-replay")["alert"]
    assert ti.skip_reason(flaws, cfg) == "data.aws.log_info.s3bucket excluded"
    assert ti.skip_reason({"data": {"integration": "pfa-threat-intel"}}, cfg) == "own enrichment event"
    assert ti.skip_reason(alert("203.0.113.66", groups=["pfa_det", "pfa_threat_intel"]), cfg) == "rule group excluded"


def test_list_fields_duplicates_and_the_per_alert_cap():
    cfg = cfg_for()
    a = {"rule": {"id": "1", "groups": []}, "data": {"sourceIPs": ["203.0.113.66", "203.0.113.66", "10.0.0.1", "203.0.113.67"],
                                                     "srcip": "203.0.113.68", "dest_ip": "203.0.113.69"}}
    assert [i["value"] for i in ti.indicators(a, cfg)] == ["203.0.113.68", "203.0.113.69", "203.0.113.66"]


# ------------------------------------------------------------------ reputation and confidence
def test_malicious_ip_is_enriched_with_reputation_and_confidence(env):
    cfg, provider, client, store = env
    [ev] = ti.process(alert("203.0.113.66"), cfg, store, client, NOW)
    t = ev["threat_intel"]
    assert ev["integration"] == "pfa-threat-intel"
    assert (t["status"], t["verdict"], t["confidence"], t["cache"]) == ("ok", "malicious", "high", "miss")
    assert t["provider"] == "abuseipdb-fixture"
    assert t["reputation"]["abuse_confidence"] == 100 and t["reputation"]["total_reports"] == 245
    assert t["indicator"] == {"type": "ip", "value": "203.0.113.66", "role": "destination", "field": "data.dest_ip"}
    assert t["alert"]["rule_id"] == "101220" and t["alert"]["agent"] == "vm-web" and t["alert"]["mitre_ids"] == ["T1071"]
    assert t["action"].startswith("none")
    assert provider.keys == {KEY} and KEY not in json.dumps(ev)


@pytest.mark.parametrize("ip,verdict,confidence", [
    ("203.0.113.67", "suspicious", "medium"), ("203.0.113.68", "no_reports", "low"), ("203.0.113.69", "known_good", "medium")])
def test_verdicts(env, ip, verdict, confidence):
    cfg, _, client, store = env
    [ev] = ti.process(alert(ip), cfg, store, client, NOW)
    assert (ev["threat_intel"]["verdict"], ev["threat_intel"]["confidence"]) == (verdict, confidence)


def test_confidence_drops_when_reports_are_old_or_few():
    cfg = cfg_for()
    old = {"abuseConfidenceScore": 90, "totalReports": 50, "numDistinctUsers": 20, "lastReportedAt": "2025-01-01T00:00:00+00:00"}
    few = {"abuseConfidenceScore": 90, "totalReports": 2, "numDistinctUsers": 1, "lastReportedAt": "2026-12-20T00:00:00+00:00"}
    assert ti.classify(old, cfg, NOW)["confidence"] == "medium"
    assert ti.classify(few, cfg, NOW)["confidence"] == "medium"
    assert ti.classify({"abuseConfidenceScore": 10, "totalReports": 1}, cfg, NOW)["verdict"] == "low_risk"


# ------------------------------------------------------------------ caching and storm control
def test_cache_serves_the_second_alert_without_a_request(env):
    cfg, provider, client, store = env
    ti.process(alert("203.0.113.66", rule_id="101220"), cfg, store, client, NOW)
    [ev] = ti.process(alert("203.0.113.66", rule_id="101221"), cfg, store, client, NOW + 60)
    assert ev["threat_intel"]["cache"] == "hit" and provider.calls["203.0.113.66"] == 1
    ti.process(alert("203.0.113.66", rule_id="101222"), cfg, store, client, NOW + 86400 + 1)  # TTL expired
    assert provider.calls["203.0.113.66"] == 2


def test_repeats_of_one_ip_for_one_rule_are_folded_and_counted(env):
    cfg, provider, client, store = env
    assert len(ti.process(alert("203.0.113.66"), cfg, store, client, NOW)) == 1
    for i in range(5):
        assert ti.process(alert("203.0.113.66"), cfg, store, client, NOW + 10 + i) == []
    [ev] = ti.process(alert("203.0.113.66"), cfg, store, client, NOW + 601)
    assert ev["threat_intel"]["suppressed_repeats"] == 5 and provider.calls["203.0.113.66"] == 1


# ------------------------------------------------------------------ failures and rate limits
def test_http_429_pauses_lookups_until_retry_after(env):
    cfg, provider, client, store = env
    [ev] = ti.process(alert("198.51.100.29"), cfg, store, client, NOW)
    assert ev["threat_intel"]["status"] == "rate_limited" and ev["threat_intel"]["until"] == "2026-12-21T12:02:00Z"
    assert ti.process(alert("203.0.113.66", rule_id="2"), cfg, store, client, NOW + 60) == []  # paused: no request, no event
    assert provider.calls["203.0.113.66"] == 0
    [ev] = ti.process(alert("203.0.113.66", rule_id="3"), cfg, store, client, NOW + 121)
    assert ev["threat_intel"]["verdict"] == "malicious"


def test_refused_key_pauses_for_an_hour(env):
    cfg, provider, client, store = env
    assert statuses(ti.process(alert("198.51.100.40"), cfg, store, client, NOW)) == ["auth_error"]
    assert ti.process(alert("203.0.113.66", rule_id="2"), cfg, store, client, NOW + 1800) == []
    assert provider.calls["203.0.113.66"] == 0


def test_outage_is_retried_once_reported_and_cached_briefly(env):
    cfg, provider, client, store = env
    assert statuses(ti.process(alert("198.51.100.50"), cfg, store, client, NOW)) == ["provider_error"]
    assert provider.calls["198.51.100.50"] == 2  # one retry
    assert ti.process(alert("198.51.100.50", rule_id="2"), cfg, store, client, NOW + 300) == []  # error cached 10 min
    assert provider.calls["198.51.100.50"] == 2
    ti.process(alert("198.51.100.50", rule_id="3"), cfg, store, client, NOW + 601)
    assert provider.calls["198.51.100.50"] == 4


@pytest.mark.parametrize("exc", [socket.timeout("timed out"), ConnectionRefusedError("refused"), OSError("ssl: certificate verify failed")])
def test_network_errors_never_raise(env, exc):
    cfg, provider, client, store = env
    provider.fail_with["203.0.113.66"] = exc
    assert statuses(ti.process(alert("203.0.113.66"), cfg, store, client, NOW)) == ["provider_error"]


def test_bad_json_and_refused_addresses(env):
    cfg, provider, client, store = env
    assert statuses(ti.process(alert("198.51.100.70"), cfg, store, client, NOW)) == ["provider_error"]
    assert ti.process(alert("198.51.100.60"), cfg, store, client, NOW) == []  # 422: cached as not applicable, silent
    ti.process(alert("198.51.100.60", rule_id="2"), cfg, store, client, NOW + 86400)
    assert provider.calls["198.51.100.60"] == 1


def test_provider_quota_nearly_used_pauses_after_enriching(env):
    cfg, provider, client, store = env
    events = ti.process(alert("192.0.2.80"), cfg, store, client, NOW)
    assert statuses(events) == ["budget_exhausted", "ok"] or statuses(events) == ["ok", "budget_exhausted"]
    assert ti.process(alert("203.0.113.66", rule_id="2"), cfg, store, client, NOW + 30) == []


def test_local_daily_budget(env):
    cfg, provider, client, store = env
    cfg["budget"]["daily_checks"] = 2
    ti.process(alert("203.0.113.66"), cfg, store, client, NOW)
    ti.process(alert("203.0.113.67"), cfg, store, client, NOW)
    assert statuses(ti.process(alert("203.0.113.68"), cfg, store, client, NOW)) == ["budget_exhausted"]
    assert provider.calls["203.0.113.68"] == 0


def test_without_a_key_the_integration_reports_disabled_once_an_hour(env):
    cfg, provider, _, store = env
    assert statuses(ti.process(alert("203.0.113.66"), cfg, store, None, NOW)) == ["disabled"]
    assert ti.process(alert("203.0.113.67"), cfg, store, None, NOW + 60) == []
    assert statuses(ti.process(alert("203.0.113.68"), cfg, store, None, NOW + 3601)) == ["disabled"]
    assert sum(provider.calls.values()) == 0


def test_plain_http_is_refused_outside_loopback():
    cfg = cfg_for(fixture=False)
    cfg["api"]["base_url"] = "http://api.abuseipdb.com/api/v2"
    provider = FakeProvider()
    res = ti.AbuseIPDB(cfg, KEY, transport=provider).check("8.8.4.4")
    assert res["kind"] == "provider_error" and "https" in res["error"] and not provider.calls


def test_main_never_fails(tmp_path, monkeypatch):
    monkeypatch.setattr(ti, "LOG_FILE", str(tmp_path / "integrations.log"))
    assert ti.main(["x"]) == 0
    assert ti.main(["x", str(tmp_path / "missing.json")]) == 0
    (tmp_path / "bad.json").write_text("{not json", encoding="utf-8")
    assert ti.main(["x", str(tmp_path / "bad.json")]) == 0
    assert "error (alert left unenriched)" in (tmp_path / "integrations.log").read_text(encoding="utf-8")


def test_main_does_not_touch_key_cache_or_network_for_alerts_without_public_ips(tmp_path, monkeypatch):
    cfg_file = ROOT / "config/threat-intel/threat-intel.json"
    touched = []
    monkeypatch.setattr(ti, "read_key", lambda p: touched.append("key") or "")
    monkeypatch.setattr(ti, "Store", lambda p: touched.append("store"))
    monkeypatch.setattr(ti, "send", lambda m: touched.append("send"))
    real = next(c for c in REAL_ALERTS if c["name"] == "k8s-private-source")["alert"]
    (tmp_path / "a.json").write_text(json.dumps(real), encoding="utf-8")
    original = ti.load_config
    monkeypatch.setattr(ti, "load_config", lambda path=None: original(str(cfg_file)))
    assert ti.main(["x", str(tmp_path / "a.json")]) == 0 and touched == []


# ------------------------------------------------------------------ output framing
def test_queue_message_keeps_the_agent_of_the_original_alert():
    ev = {"integration": "pfa-threat-intel", "threat_intel": {"status": "ok"}}
    assert ti.queue_message(ev, {"id": "000", "name": "wazuh.manager"}).startswith("1:pfa-threat-intel:{")
    msg = ti.queue_message(ev, {"id": "002", "name": "vm-web", "ip": "10.10.10.20"})
    assert msg.startswith("1:[002] (vm-web) 10.10.10.20->pfa-threat-intel:{")
    assert ti.queue_message(ev, {"id": "003", "name": "a:b", "ip": "fe80::1"}).startswith("1:[003] (a|:b) fe80|:|:1->")
