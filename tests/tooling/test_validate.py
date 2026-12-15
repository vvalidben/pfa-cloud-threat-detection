"""Tests for scripts/validate.py: each guard must reject what it is meant to reject."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import jsonschema
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import validate  # noqa: E402


# ---------------------------------------------------------------- hygiene
@pytest.mark.parametrize("path", [
    ".env", "infra/.env.prod", "infra/terraform/aws/terraform.tfstate",
    "infra/terraform/aws/terraform.tfstate.backup", "infra/terraform/.terraform/providers/x",
    "infra/terraform/lab.tfvars", "config/siem/wazuh/client.keys", "config/siem/certs/admin.pem",
    "infra/ansible/files/id_ed25519", "kubeconfig", "reports/raw/prowler.json",
    "captures/attack.pcap", "infra/vagrant/.vagrant/machines/x", "config/siem/authd.pass",
])
def test_hygiene_rejects_sensitive_files(path):
    assert validate.hygiene_violations([path]), path


@pytest.mark.parametrize("path", [
    ".env.example", "infra/terraform/lab.tfvars.example", "infra/terraform/.terraform.lock.hcl",
    "tests/detections/DET-01/positive.log", "docs/architecture.md",
])
def test_hygiene_allows_safe_files(path):
    assert validate.hygiene_violations([path]) == []


def test_hygiene_rejects_logs_outside_tests():
    assert validate.hygiene_violations(["reports/wazuh-alerts.log"])
    assert validate.hygiene_violations(["config/siem/archive.jsonl"])


def test_hygiene_rejects_large_files():
    assert validate.hygiene_violations(["docs/big.md"], {"docs/big.md": validate.MAX_FILE_BYTES + 1})


# ---------------------------------------------------------------- secrets
def test_secret_scan_finds_real_looking_tokens():
    fake_aws = "AKIA" + "Q" * 16
    fake_tg = "123456789:" + "A" * 35
    assert validate.secret_findings("x", f"key={fake_aws}")
    assert validate.secret_findings("x", f"bot={fake_tg}")
    # Built at runtime so the literal header never appears in the repository.
    header = "-----BEGIN OPENSSH " + "PRIVATE KEY-----"
    assert validate.secret_findings("x", header)


def test_secret_scan_allows_documented_example_key():
    assert validate.secret_findings("x", "AKIAIOSFODNN7EXAMPLE") == []


# ---------------------------------------------------------------- allow-list
def _allowlist() -> dict:
    return yaml.safe_load((ROOT / "tests/attack-scenarios/allowlist.yml").read_text(encoding="utf-8"))


def test_committed_allowlist_is_valid():
    assert validate.allowlist_violations(_allowlist()) == []


@pytest.mark.parametrize("mutate, expected", [
    (lambda d: d["hosts"].append({"name": "evil", "ip": "8.8.8.8", "ports": [22]}), "outside"),
    (lambda d: d["hosts"].append({"name": "host", "ip": "10.10.10.1", "ports": [22]}), "never_target"),
    (lambda d: d["never_target"].remove("10.10.10.66"), "10.10.10.66"),
    (lambda d: d.update(lab_cidr="203.0.113.0/24"), "not a private range"),
    (lambda d: d["minio"].update(endpoint="http://198.51.100.7:9000"), "not an allow-listed host"),
    (lambda d: d["kubernetes"]["namespaces"].append("soar"), "both allowed and forbidden"),
    (lambda d: d["aws"].update(account_id="123456789012"), "must not be committed"),
])
def test_allowlist_rejects_out_of_scope_targets(mutate, expected):
    data = _allowlist()
    mutate(data)
    assert any(expected in p for p in validate.allowlist_violations(data))


# ---------------------------------------------------------------- detection metadata
def _schema():
    return jsonschema.Draft202012Validator(
        json.loads((ROOT / "detections/metadata/schema.json").read_text(encoding="utf-8")))


def _meta(det="DET-01"):
    return yaml.safe_load((ROOT / f"detections/metadata/{det}.yml").read_text(encoding="utf-8"))


def test_all_committed_metadata_is_schema_valid():
    schema = _schema()
    for path in (ROOT / "detections/metadata").glob("DET-*.yml"):
        errors = list(schema.iter_errors(yaml.safe_load(path.read_text(encoding="utf-8"))))
        assert not errors, (path.name, [e.message for e in errors])


@pytest.mark.parametrize("mutate", [
    lambda m: m.update(id="DET-1"),
    lambda m: m["attack"].update(techniques=["T110"]),
    lambda m: m["wazuh"].update(rule_id=5710),          # outside the custom-rule range
    lambda m: m.update(status="done"),
    lambda m: m.update(threats=[]),
    lambda m: m.update(unexpected_field=True),
])
def test_schema_rejects_invalid_metadata(mutate):
    meta = _meta()
    mutate(meta)
    assert list(_schema().iter_errors(meta))
