"""Offline tests of the detection framework (Sprint 7): metadata, rule files, test cases and the
guards in scripts/validate.py. They need no SIEM. Whether the rules actually FIRE is proven by
scripts/test_detections.py (logtest + live), never by these tests: parsing is not validation."""
from __future__ import annotations

import copy
import re
import importlib.util
import json
import sys
from pathlib import Path

import jsonschema
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import validate  # noqa: E402

IMPLEMENTED = sorted(
    p.stem for p in (ROOT / "detections/metadata").glob("DET-*.yml")
    if yaml.safe_load(p.read_text(encoding="utf-8"))["status"] in ("implemented", "deployed", "tested", "verified"))
REQUESTED = {  # Sprint 7 brief -> detection
    "Multiple Failed Authentication Attempts": "DET-01",
    "Suspicious IAM Activity": "DET-15",
    "Unauthorized Privilege Escalation": "DET-07",
    "Cloud Audit Logging Disabled or Modified": "DET-16",
    "Public Cloud Storage Exposure": "DET-12",
}
REQUESTED_S8 = {  # Sprint 8 brief -> detection
    "Suspicious Cloud API Enumeration": "DET-19",
    "Unusual Privileged Identity Creation": "DET-03",
    "Abnormal Object Storage Access": "DET-13",
    "Suspicious Outbound Network Activity": "DET-22",
    "Unusual Cloud Resource Creation": "DET-06",
    "Suspicious Linux Process Execution": "DET-23",
    "Monitoring Agent Disabled": "DET-21",
    "Firewall or Security Group Modification": "DET-24",
    "Container Runtime Anomalies": "DET-09",
    "Suspicious Access Patterns": "DET-14",
}


def _meta(det: str) -> dict:
    return yaml.safe_load((ROOT / f"detections/metadata/{det}.yml").read_text(encoding="utf-8"))


def _schema():
    return jsonschema.Draft202012Validator(
        json.loads((ROOT / "detections/metadata/schema.json").read_text(encoding="utf-8")))


def _cases(det: str, kind: str) -> list[dict]:
    return json.loads((ROOT / f"tests/detections/{det}/{kind}.json").read_text(encoding="utf-8"))["cases"]


def _load_runner():
    spec = importlib.util.spec_from_file_location("pfa_test_detections", ROOT / "scripts" / "test_detections.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["pfa_test_detections"] = mod
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------- the five requested detections
def test_the_sprint7_detections_are_verified():
    for title, det in REQUESTED.items():
        meta = _meta(det)
        assert meta["status"] == "verified", (title, det)
        assert meta["name"].lower() == title.lower(), (title, meta["name"])


def test_at_least_fifteen_detections_are_built_and_the_sprint8_ones_are_tested():
    assert len(IMPLEMENTED) >= 15
    for title, det in REQUESTED_S8.items():
        meta = _meta(det)
        assert meta["status"] in ("tested", "verified"), (title, det, meta["status"])
        assert meta["name"].lower() == title.lower(), (title, meta["name"])


@pytest.mark.parametrize("det", sorted(REQUESTED_S8.values()))
def test_sprint8_rules_document_telemetry_and_tuning(det):
    meta = _meta(det)
    assert meta["telemetry"]["required"] and "missing" in meta["telemetry"]
    assert meta.get("tuning"), det


@pytest.mark.parametrize("det", sorted(REQUESTED.values()) + sorted(REQUESTED_S8.values()))
def test_every_required_attribute_is_documented(det):
    meta = _meta(det)
    # rule id, name, description, severity, log source, logic, fields, MITRE, FPs,
    # investigation, response, positive test, negative test (Sprint 7 brief)
    for key in ("id", "name", "description", "severity", "log_sources", "logic", "key_fields",
                "attack", "false_positives", "investigation", "response", "tests", "validation", "telemetry"):
        assert meta.get(key), (det, key)
    assert meta["wazuh"]["rule_id"] and meta["wazuh"]["variants"]
    assert meta["tests"]["positive"] and meta["tests"]["negative"]


@pytest.mark.parametrize("det", IMPLEMENTED)
def test_validator_finds_no_problem(det):
    assert validate._implemented_files(det, _meta(det), yaml) == []


def test_no_rule_id_collision_with_ingestion_rules():
    assert validate._rule_id_collisions() == []


# ---------------------------------------------------------------- test-case files
@pytest.mark.parametrize("det", IMPLEMENTED)
def test_cases_are_well_formed(det):
    for kind in ("positive", "negative"):
        cases = _cases(det, kind)
        assert cases, (det, kind)
        for case in cases:
            assert case["events"] and case["expect"] and case["origin"], case.get("name")
            assert case["origin"].split(":")[0] in ("real", "derived", "synthetic"), case["origin"]
            assert case.get("log_format", "json") in ("json", "syslog", "audit")  # Wazuh log formats used


@pytest.mark.parametrize("det", IMPLEMENTED)
def test_fixtures_carry_no_credentials(det):
    for kind in ("positive", "negative"):
        text = (ROOT / f"tests/detections/{det}/{kind}.json").read_text(encoding="utf-8")
        assert "Signature=" not in text                      # MinIO audits the SigV4 header: redacted
        assert "BEGIN" not in text and "eyJ" not in text      # no PEM blocks, no JWT tokens
        assert not re.search(r"(AKIA|ASIA)(?!IOSFODNN7EXAMPLE)[A-Z0-9]{16}", text)  # AWS docs example only
        for case in json.loads(text)["cases"]:
            for ev in case["events"]:
                if isinstance(ev, dict) and "accessKey" in ev:  # MinIO: only the workload key or the placeholder
                    assert ev["accessKey"] in ("shop-api", "lab-root-key", "soar-responder"), ev["accessKey"]  # lab identity names, never the root key


def test_most_cases_come_from_real_events():
    origins = [c["origin"].split(":")[0] for det in IMPLEMENTED for k in ("positive", "negative") for c in _cases(det, k)]
    # synthetic only where the event cannot be produced or captured (see each case's origin)
    assert origins.count("synthetic") <= len(origins) // 10, origins.count("synthetic")
    assert origins.count("real") + origins.count("derived") >= len(origins) * 9 // 10


# ---------------------------------------------------------------- validator guards
def test_validator_rejects_metadata_that_drifts_from_the_xml():
    meta = copy.deepcopy(_meta("DET-07"))
    meta["wazuh"]["variants"] = meta["wazuh"]["variants"][:-1]
    assert any("differ from the Wazuh XML" in p for p in validate._implemented_files("DET-07", meta, yaml))


def test_validator_rejects_an_untested_alerting_rule(tmp_path, monkeypatch):
    det_dir = tmp_path / "tests/detections/DET-12"
    det_dir.mkdir(parents=True)
    positives = [c for c in _cases("DET-12", "positive") if "101124" not in c["expect"]]
    (det_dir / "positive.json").write_text(json.dumps({"cases": positives}), encoding="utf-8")
    (det_dir / "negative.json").write_text(json.dumps({"cases": _cases("DET-12", "negative")}), encoding="utf-8")
    for sub in ("detections/rules/sigma", "detections/rules/wazuh"):
        (tmp_path / sub).mkdir(parents=True)
        src = ROOT / sub / ("DET-12.yml" if "sigma" in sub else "DET-12.xml")
        (tmp_path / sub / src.name).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setattr(validate, "ROOT", tmp_path)
    problems = validate._implemented_files("DET-12", _meta("DET-12"), yaml)
    assert "DET-12: alerting rule 101124 has no positive test case" in problems


def test_validator_rejects_a_negative_case_expecting_an_alert(tmp_path, monkeypatch):
    det_dir = tmp_path / "tests/detections/DET-16"
    det_dir.mkdir(parents=True)
    negatives = _cases("DET-16", "negative")
    negatives[0] = dict(negatives[0], expect=["101162"])
    (det_dir / "positive.json").write_text(json.dumps({"cases": _cases("DET-16", "positive")}), encoding="utf-8")
    (det_dir / "negative.json").write_text(json.dumps({"cases": negatives}), encoding="utf-8")
    for sub, name in (("detections/rules/sigma", "DET-16.yml"), ("detections/rules/wazuh", "DET-16.xml")):
        (tmp_path / sub).mkdir(parents=True)
        (tmp_path / sub / name).write_text((ROOT / sub / name).read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setattr(validate, "ROOT", tmp_path)
    assert any("expects an alerting rule" in p for p in validate._implemented_files("DET-16", _meta("DET-16"), yaml))


@pytest.mark.parametrize("mutate, why", [
    (lambda m: m["wazuh"].update(rule_id=100107), "Sprint 1 id range, now taken by ingestion rules"),
    (lambda m: m.pop("validation"), "validated needs results"),
    (lambda m: m.pop("investigation"), "implemented needs investigation steps"),
    (lambda m: m.update(severity="Severe"), "severity is an enum"),
])
def test_schema_rejects(mutate, why):
    meta = _meta("DET-16")
    mutate(meta)
    assert list(_schema().iter_errors(meta)), why


def test_deprecated_detection_must_name_its_successor():
    meta = _meta("DET-A1")
    assert meta["status"] == "deprecated" and meta["superseded_by"] == "DET-16"
    meta.pop("superseded_by")
    assert list(_schema().iter_errors(meta))


# ---------------------------------------------------------------- runner helpers
def test_runner_knows_the_alerting_rules():
    runner = _load_runner()
    assert runner.alerting_ids("DET-15") == {"101150", "101151", "101152", "101153", "101154", "101155"}
    assert "101159" not in runner.alerting_ids("DET-15")  # level-0 expected-activity rule


def test_runner_wraps_cloudtrail_like_the_wodle():
    runner = _load_runner()
    case = next(c for c in _cases("DET-16", "positive") if c.get("wrap") == "cloudtrail")
    msg = json.loads(runner.event_text(case["events"][0], case, "run-x"))
    assert msg["integration"] == "aws" and msg["aws"]["source"] == "cloudtrail"
    assert msg["aws"]["log_info"]["replay_run"] == "run-x"
    assert msg["aws"]["log_info"]["s3bucket"] == "pfa-replay:flaws.cloud"


# ---------------------------------------------------------------- results are never invented
def test_validator_refuses_a_status_without_evidence(tmp_path, monkeypatch):
    # A self-contained report: DET-X has deployment and logtest evidence but no live run,
    # DET-Y has a failed live scenario. Neither may be called "verified".
    (tmp_path / "reports").mkdir()
    (tmp_path / "reports" / "detection-test-results.csv").write_text(
        "detection,stage,verdict\n"
        "DET-X,deployed,PASS\nDET-X,tested,PASS\n"
        "DET-Y,deployed,PASS\nDET-Y,tested,PASS\nDET-Y,verified,PASS\nDET-Y,verified,FAIL\n", encoding="utf-8")
    monkeypatch.setattr(validate, "ROOT", tmp_path)
    problems = validate._status_backed_by_evidence({"DET-X": {"status": "verified"}})
    assert any("no 'verified' evidence" in p for p in problems), problems
    assert validate._status_backed_by_evidence({"DET-X": {"status": "tested"}}) == []
    problems = validate._status_backed_by_evidence({"DET-Y": {"status": "verified"}})
    assert any("'verified' evidence has non-PASS rows" in p for p in problems), problems
    assert validate._status_backed_by_evidence({"DET-Z": {"status": "deployed"}})  # no evidence at all


def test_validator_refuses_group_alternation_without_pcre2(tmp_path, monkeypatch):
    # the exact rule that made analysisd refuse pfa_ingestion_rules.xml on 2026-12-21 (Sprint 9)
    rules = tmp_path / "config/siem/wazuh/rules"
    rules.mkdir(parents=True)
    (tmp_path / "detections/rules/wazuh").mkdir(parents=True)
    bad = ('<group name="t,"><rule id="100172" level="5"><if_sid>100170</if_sid>'
           '<field name="threat_intel.status">^(rate_limited|auth_error)$</field><description>x</description></rule></group>')
    (rules / "t.xml").write_text(bad, encoding="utf-8")
    monkeypatch.setattr(validate, "ROOT", tmp_path)
    assert any("100172" in p and "pcre2" in p for p in validate._regex_flavour())
    (rules / "t.xml").write_text(bad.replace("<field name", '<field type="pcre2" name'), encoding="utf-8")
    assert validate._regex_flavour() == []
    (rules / "t.xml").write_text(bad.replace("^(rate_limited|auth_error)$", "^rate_limited$|^auth_error$"), encoding="utf-8")
    assert validate._regex_flavour() == []  # top-level alternation is valid OS_Regex


def test_validator_refuses_a_child_rule_before_its_parent(tmp_path, monkeypatch):
    rules = tmp_path / "detections/rules/wazuh"
    rules.mkdir(parents=True)
    (tmp_path / "config/siem/wazuh/rules").mkdir(parents=True)
    child = '<rule id="101156" level="3"><if_sid>101152</if_sid><description>c</description></rule>'
    parent = '<rule id="101152" level="10"><if_sid>100140</if_sid><description>p</description></rule>'
    monkeypatch.setattr(validate, "ROOT", tmp_path)
    (rules / "DET-15.xml").write_text(f'<group name="t,">{child}{parent}</group>', encoding="utf-8")
    assert any("101156" in p and "defined later" in p for p in validate._parent_order())
    (rules / "DET-15.xml").write_text(f'<group name="t,">{parent}{child}</group>', encoding="utf-8")
    assert validate._parent_order() == []


def test_committed_statuses_are_backed_by_the_report():
    metas = {p.stem: yaml.safe_load(p.read_text(encoding="utf-8")) for p in (ROOT / "detections/metadata").glob("DET-*.yml")}
    assert validate._status_backed_by_evidence(metas) == []
