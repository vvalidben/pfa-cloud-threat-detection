"""Offline checks of the Sprint 10 campaign (no lab needed): definitions, allow-list enforcement,
timestamps and the metric arithmetic. The live results come only from `simulate.py run`."""
from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

import pytest
import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import campaign  # noqa: E402


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


attacker = _load("pfa_attacker", HERE / "attacker.py")
sim = _load("pfa_simulate", HERE / "simulate.py")
ALLOW = yaml.safe_load((ROOT / "tests/attack-scenarios/allowlist.yml").read_text(encoding="utf-8"))


# ------------------------------------------------------------------ definitions
def test_six_requested_scenarios_with_required_fields():
    names = [s["name"] for s in campaign.SCENARIOS]
    assert [s["id"] for s in campaign.SCENARIOS] == ["S1", "S2", "S3", "S4", "S5", "S6"]
    for word in ("SSH", "IAM enumeration", "privilege modification", "storage policy", "process execution", "Logging impairment"):
        assert any(word.lower() in n.lower() for n in names), word
    for s in campaign.SCENARIOS:
        for key in ("objective", "attack", "telemetry", "actor", "simulation", "false_positives", "cleanup", "detections", "tests"):
            assert s.get(key), (s["id"], key)
        kinds = {t["kind"] for t in s["tests"]}
        assert kinds == {"positive", "benign"}, (s["id"], "needs positive AND benign tests")


def test_test_ids_unique_and_well_formed():
    ids = [t["id"] for _, t in campaign.all_tests()]
    assert len(ids) == len(set(ids))
    for s, t in campaign.all_tests():
        assert re.fullmatch(rf"{s['id']}-[PB]\d", t["id"]) and (t["id"][3] == "P") == (t["kind"] == "positive"), t["id"]
        assert t["source"] in sim.SOURCE_HOST, t["id"]


def test_expected_rules_exist_and_are_alerting_rules_of_the_scenario_detections():
    rules = sim.rules_index()
    for s, t in campaign.all_tests():
        for rid in t.get("expect") or t.get("proof"):
            assert rid in rules, (t["id"], rid)
        if t["kind"] == "positive":
            alerting = set().union(*(sim.td.alerting_ids(d) for d in s["detections"]))
            assert set(t["expect"]) <= alerting, (t["id"], t["expect"])
        else:
            assert not set(t["proof"]) & sim.all_alerting(), (t["id"], "a benign proof must not be an alerting rule")


def test_attack_techniques_are_named_and_covered_by_the_detections():
    names = sim.technique_names()
    for s in campaign.SCENARIOS:
        claimed = set()
        for d in s["detections"]:
            claimed |= set(yaml.safe_load((ROOT / f"detections/metadata/{d}.yml").read_text(encoding="utf-8"))["attack"]["techniques"])
        for tech in s["attack"]:
            assert tech in names, (s["id"], tech)
            assert tech in claimed or tech in sim.EXTRA_NAMES, (s["id"], tech, "not claimed by the scenario's detections")


# ------------------------------------------------------------------ allow-list enforcement
@pytest.mark.parametrize("host,port", [("vm-db", 22), ("vm-web", 3389), ("vm-k3s", 80)])
def test_attacker_refuses_unlisted_hosts_and_ports(host, port):
    with pytest.raises(attacker.Refused):
        attacker.host_ip(ALLOW, host, port)


def test_attacker_refuses_never_targets_even_if_listed():
    allow = {**ALLOW, "hosts": ALLOW["hosts"] + [{"name": "host", "ip": "10.10.10.1", "ports": [22]}]}
    with pytest.raises(attacker.Refused):
        attacker.host_ip(allow, "host", 22)


@pytest.mark.parametrize("path,restricted,ok", [
    ("/api/v1/namespaces/shop/secrets", False, True),
    ("/api/v1/namespaces/kube-system/secrets", True, False),
    ("/api/v1/namespaces/soar/secrets", True, False),
    ("/api/v1/namespaces/security/secrets", False, False),
    ("/api/v1/namespaces/monitoring/configmaps/x", False, False),
    ("/api/v1/namespaces/monitoring/configmaps/x", True, True),
    ("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings?dryRun=All", False, True),
    ("/apis/rbac.authorization.k8s.io/v1/clusterroles", False, False),
    ("/api/v1/nodes", False, False),
])
def test_attacker_kubernetes_scope(path, restricted, ok):
    if ok:
        attacker.check_k8s(ALLOW, path, restricted)
    else:
        with pytest.raises(attacker.Refused):
            attacker.check_k8s(ALLOW, path, restricted)


@pytest.mark.parametrize("path,ok", [("/shop-invoices/", True), ("/pfa-dettest-atk-1/x", True), ("/minio/admin/v3/set-config-kv", True),
                                     ("/someone-else/", False), ("/prod-backups/x", False)])
def test_attacker_storage_scope(path, ok):
    if ok:
        attacker.check_s3(ALLOW, path)
    else:
        with pytest.raises(attacker.Refused):
            attacker.check_s3(ALLOW, path)


def test_every_campaign_step_is_inside_the_allow_list():
    """Build all steps exactly as `run` does and pass each one through the attacker's checks."""
    c = sim.Campaign.__new__(sim.Campaign)
    c.marker, c.allow, c.allow_logging, c.steps, c.log = "pfa-dettest-atk-000000", ALLOW, True, {}, []
    captured: list[tuple[dict, bool]] = []

    def fake_attack(steps, restricted=False):
        for st in steps:
            captured.append((st, restricted))
            c.steps[st["id"]] = {"status": 403, "out": ""}
        return {"steps": steps}
    c.attack = fake_attack
    for s in campaign.SCENARIOS:
        getattr(c, s["id"].lower())()
    assert len(captured) > 50
    for st, restricted in captured:
        if st["op"] in ("ssh", "ssh_fail", "clock"):
            attacker.host_ip(ALLOW, st["host"], 22)
        elif st["op"] == "k8s":
            attacker.check_k8s(ALLOW, st["path"], restricted)
        elif st["op"] == "s3":
            attacker.check_s3(ALLOW, st["path"])
    monitoring = [st for st, r in captured if "/namespaces/monitoring/" in st.get("path", "")]
    assert monitoring and all(r for st, r in captured if st in monitoring), "monitoring only with the restricted flag"


# ------------------------------------------------------------------ time and metrics
def test_event_time_from_each_source_format():
    t = sim.event_time
    assert t({"predecoder": {"timestamp": "2026-12-21T21:22:26.778283+00:00"}}, "syslog") == pytest.approx(1797888146.778283)
    assert t({"data": {"requestReceivedTimestamp": "2026-12-21T21:30:11.957038Z"}}, "k8s") == pytest.approx(1797888611.957038)
    assert t({"data": {"time": "2026-12-21T21:30:12.135237717Z"}}, "minio") == pytest.approx(1797888612.135238)
    assert t({"full_log": "type=SYSCALL msg=audit(1797887970.202:2808): arch=c000003e"}, "auditd") == pytest.approx(1797887970.202)
    assert t({"full_log": "ossec: Agent stopped: 'vm-web->any'."}, "agent_stop") is None
    assert sim.parse_ts("2026-12-21T21:22:27.346+0000") == pytest.approx(1797888147.346)


def _evidence(found: bool, offsets: dict) -> dict:
    clocks = {h: {"offset": o, "uncertainty": 0.01} for h, o in offsets.items()}
    test = {"id": "S1-P1", "kind": "positive", "name": "x", "expect": ["101010"], "source": "syslog"}
    alert = {"id": "1.1", "timestamp": "2026-12-21T21:22:27.346+0000", "rule": {"id": "101010", "level": 10, "description": "d"},
             "event_time": 1797888146.778283, "event": "sshd[1]: Invalid user x"}
    benign = {"id": "S1-B1", "kind": "benign", "name": "b", "proof": ["5710"], "source": "syslog"}
    return {"utc": "20261222T000000Z", "clocks": {"before": clocks, "after": clocks}, "steps": {},
            "rows": [{"scenario": "S1", "test": test, "since": 1797888140.0, "alert": alert if found else None},
                     {"scenario": "S1", "test": benign, "since": 1797888000.0, "alert": None, "det_hits": []}]}


def test_delay_is_corrected_for_clock_offsets():
    [pos, _] = sim.evaluate(_evidence(True, {"wsl": 0, "manager": 0.2, "vm-web": -0.5, "vm-k3s": 0}))
    assert pos["delay_raw_s"] == pytest.approx(0.568, abs=1e-3)
    assert pos["delay_s"] == pytest.approx(0.568 - 0.2 - 0.5, abs=1e-3)  # manager ahead, vm-web behind
    assert pos["result"] == "DETECTED"


def test_missed_positive_and_unprocessed_benign_are_reported_as_such():
    pos, ben = sim.evaluate(_evidence(False, {"wsl": 0, "manager": 0, "vm-web": 0, "vm-k3s": 0}))
    assert pos["result"] == "MISSED" and pos["delay_s"] == ""
    assert ben["result"] == "NOT PROCESSED"
