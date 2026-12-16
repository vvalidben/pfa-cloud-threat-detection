"""Unit tests for the pure parts of scripts/verify-cloud-logging.py (synthetic records only)."""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("verify_cloud_logging", ROOT / "scripts" / "verify-cloud-logging.py")
vcl = importlib.util.module_from_spec(_spec)
sys.modules["verify_cloud_logging"] = vcl  # needed by @dataclass before exec
_spec.loader.exec_module(vcl)

PROBE = vcl.PROBE_SA
T0 = 1_800_000_000.0  # fixed epoch for the synthetic records


def _audit(resource: str, code: int, user: str = PROBE, ts: float = T0 + 5, audit_id: str = "a1") -> str:
    iso = __import__("datetime").datetime.fromtimestamp(ts, __import__("datetime").timezone.utc).isoformat().replace("+00:00", "Z")
    return json.dumps({
        "kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata", "auditID": audit_id,
        "stage": "ResponseComplete", "verb": "get" if resource == "configmaps" else "list",
        "user": {"username": user}, "sourceIPs": ["10.10.10.1"],
        "objectRef": {"resource": resource, "namespace": "security"},
        "responseStatus": {"code": code}, "stageTimestamp": iso,
    })


# ------------------------------------------------------------------ Kubernetes audit
def test_k8s_audit_finds_allowed_and_denied():
    lines = [_audit("configmaps", 200, audit_id="ok"), _audit("secrets", 403, audit_id="deny")]
    assert vcl.match_k8s_audit(lines, PROBE, T0) == {"allowed": "ok", "denied": "deny"}


def test_k8s_audit_ignores_older_events_other_users_and_garbage():
    lines = [
        _audit("configmaps", 200, ts=T0 - 100),            # before the test run
        _audit("secrets", 403, user="system:admin"),        # someone else
        "not json at all",
        _audit("secrets", 200),                             # allowed secrets read: not the expected denial
    ]
    assert vcl.match_k8s_audit(lines, PROBE, T0) == {"allowed": None, "denied": None}


# ------------------------------------------------------------------ ufw
def test_parse_ufw_block_line():
    line = ("Dec 15 20:00:00 vm-web kernel: [UFW BLOCK] IN=lab0 OUT= MAC=00:15:5d SRC=10.10.10.1 "
            "DST=10.10.10.20 LEN=52 PROTO=TCP SPT=51515 DPT=2323 WINDOW=64240 SYN URGP=0")
    assert vcl.parse_ufw_block(line) == {"SRC": "10.10.10.1", "DST": "10.10.10.20", "PROTO": "TCP", "SPT": "51515", "DPT": "2323"}


def test_parse_ufw_ignores_other_lines():
    assert vcl.parse_ufw_block("kernel: [UFW ALLOW] SRC=1.2.3.4") is None


# ------------------------------------------------------------------ CloudTrail
RECORDS = [
    {"eventName": "GetUser", "userIdentity": {"type": "IAMUser", "userName": "dev-bob"}, "userAgent": "aws-cli/2 app/pfa-verify-x"},
    {"eventName": "ListUsers", "userIdentity": {"type": "IAMUser", "userName": "logging-probe"},
     "errorCode": "AccessDenied", "userAgent": "aws-cli/2 app/pfa-verify-abc"},
    {"eventName": "GetUser", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::000000000000:user/lab/probes/logging-probe"},
     "userAgent": "aws-cli/2 app/pfa-verify-abc"},
]


def test_cloudtrail_match_by_user_event_and_marker():
    rec = vcl.find_cloudtrail_records(RECORDS, "logging-probe", "GetUser", "pfa-verify-abc")
    assert rec is RECORDS[2]  # user name taken from the ARN when userName is absent


def test_cloudtrail_requires_expected_error_code():
    assert vcl.find_cloudtrail_records(RECORDS, "logging-probe", "ListUsers", error="AccessDenied") is RECORDS[1]
    assert vcl.find_cloudtrail_records(RECORDS, "logging-probe", "ListUsers", error="NoSuchEntity") is None


def test_cloudtrail_wrong_marker_or_user_not_matched():
    assert vcl.find_cloudtrail_records(RECORDS, "logging-probe", "GetUser", "pfa-verify-other") is None
    assert vcl.find_cloudtrail_records(RECORDS, "nobody", "GetUser") is None


# ------------------------------------------------------------------ trail / bucket evaluation
GOOD_TRAIL = {"IsMultiRegionTrail": True, "LogFileValidationEnabled": True}
GOOD_STATUS = {"IsLogging": True}
GOOD_SELECTORS = {"AdvancedEventSelectors": [{"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}]}]}


def test_trail_all_good():
    assert all(ok for _, ok, _ in vcl.evaluate_trail(GOOD_TRAIL, GOOD_STATUS, GOOD_SELECTORS))


@pytest.mark.parametrize("trail, status, selectors, failing", [
    (GOOD_TRAIL, {"IsLogging": False}, GOOD_SELECTORS, "trail is logging"),
    (GOOD_TRAIL, {"IsLogging": True, "LatestDeliveryError": "AccessDenied"}, GOOD_SELECTORS, "no delivery error"),
    ({**GOOD_TRAIL, "IsMultiRegionTrail": False}, GOOD_STATUS, GOOD_SELECTORS, "multi-region (captures IAM/global events)"),
    (GOOD_TRAIL, GOOD_STATUS, {"AdvancedEventSelectors": []}, "management events selected"),
])
def test_trail_detects_each_problem(trail, status, selectors, failing):
    results = {name: ok for name, ok, _ in vcl.evaluate_trail(trail, status, selectors)}
    assert results[failing] is False


GOOD_BUCKET = dict(
    encryption={"ServerSideEncryptionConfiguration": {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}},
    pab={"PublicAccessBlockConfiguration": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}},
    policy='{"Statement":[{"Effect":"Deny","Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}',
    lifecycle={"Rules": [{"Status": "Enabled", "Expiration": {"Days": 7}}]},
    ownership={"OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]}},
)


def test_bucket_all_good():
    assert all(ok for _, ok, _ in vcl.evaluate_bucket(**GOOD_BUCKET))


def test_bucket_detects_public_access_gap_and_missing_lifecycle():
    bad = {**GOOD_BUCKET,
           "pab": {"PublicAccessBlockConfiguration": {**GOOD_BUCKET["pab"]["PublicAccessBlockConfiguration"], "RestrictPublicBuckets": False}},
           "lifecycle": {"Rules": []}}
    results = {name: ok for name, ok, _ in vcl.evaluate_bucket(**bad)}
    assert results["block public access (4/4)"] is False
    assert results["retention lifecycle"] is False


# ------------------------------------------------------------------ verdict: never claim success without evidence
def _c(area, result):
    return vcl.Check("local", area, "x", result)


def test_verdict_requires_found_events():
    assert vcl.verdict([_c("status", vcl.PASS), _c("storage", vcl.PASS)])[1] == 2  # config OK but no event found


def test_verdict_not_verified_and_fail():
    assert vcl.verdict([_c("availability", vcl.PASS), _c("status", vcl.NOT_VERIFIED)])[1] == 2
    assert vcl.verdict([_c("availability", vcl.PASS), _c("storage", vcl.FAIL)])[1] == 1


def test_verdict_verified_only_with_evidence():
    assert vcl.verdict([_c("status", vcl.PASS), _c("availability", vcl.PASS), _c("delivery", vcl.SKIPPED)])[1] == 0


def test_run_source_port_is_ephemeral_and_varies():
    # A per-run source port is what stops an earlier run's ufw/Suricata events
    # from satisfying this run's network checks.
    ports = {vcl.run_source_port() for _ in range(200)}
    assert all(40000 <= p < 60000 for p in ports)
    assert len(ports) > 100


def test_siem_query_is_scoped_to_this_run():
    q = vcl.siem_query("100104", since_epoch=1_797_000_000.0, agent="vm-web", phrase=("full_log", "SPT=41498"))
    filters = q["query"]["bool"]["filter"]
    assert {"term": {"rule.id": "100104"}} in filters
    assert {"term": {"agent.name": "vm-web"}} in filters
    assert {"match_phrase": {"full_log": "SPT=41498"}} in filters
    rng = next(f["range"]["timestamp"] for f in filters if "range" in f)
    assert rng == {"gte": 1_796_999_995_000, "format": "epoch_millis"}  # generation time - 5 s, never older runs
    assert q["size"] == 1 and q["sort"] == [{"timestamp": "asc"}]


def test_parse_time_accepts_wazuh_alert_timestamps():
    # Wazuh alerts use a colon-less UTC offset.
    assert vcl._parse_time("2026-12-16T11:40:00.123+0000") == vcl._parse_time("2026-12-16T11:40:00.123Z")


def test_probe_retries_when_the_source_port_cannot_be_bound():
    # A bind failure means NO packet was sent: it must never be read as "blocked".
    attempts = []

    def fake_connect(ip, port, timeout, source_port):
        attempts.append(source_port)
        if len(attempts) < 3:
            raise OSError(10048, "address in use")
        return False  # sent, then dropped by the firewall: the expected outcome

    sport = vcl.probe_from_unique_port("10.10.10.20", 2323, connect=fake_connect)
    assert len(attempts) == 3 and sport == attempts[-1]


def test_probe_gives_up_loudly():
    def never(ip, port, timeout, source_port):
        raise OSError(10013, "excluded port range")

    with pytest.raises(RuntimeError):
        vcl.probe_from_unique_port("10.10.10.20", 2323, tries=3, connect=never)
