"""Unit tests for scripts/replay-cloudtrail.py: the replayed events must be shaped exactly
like the Wazuh aws-s3 module output, otherwise the built-in AWS rules do not apply."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("replay_cloudtrail", ROOT / "scripts" / "replay-cloudtrail.py")
rc = importlib.util.module_from_spec(_spec)
sys.modules["replay_cloudtrail"] = rc
_spec.loader.exec_module(rc)

RECORD = {
    "eventVersion": "1.05", "eventTime": "2017-02-12T23:09:33Z", "eventSource": "ec2.amazonaws.com",
    "eventName": "CreateTags", "awsRegion": "us-west-2", "sourceIPAddress": "255.253.125.115",
    "recipientAccountId": "811596193553", "errorCode": None,
    "userIdentity": {"type": "IAMUser", "userName": "backup"},
    "resources": [{"ARN": "arn:aws:ec2:us-west-2::snapshot/snap-1"}],
    "requestParameters": "plain string", "responseElements": None,
}


def test_message_matches_the_aws_s3_module_envelope():
    msg = rc.wazuh_aws_message(RECORD, "flaws_cloudtrail00.json.gz", "run1")
    assert msg["integration"] == "aws"                      # rule 80200
    assert msg["aws"]["source"] == "cloudtrail"             # rule 80202
    assert msg["aws"]["eventName"] == "CreateTags"
    assert msg["aws"]["aws_account_id"] == "811596193553"
    assert msg["aws"]["source_ip_address"] == "255.253.125.115"


def test_replayed_events_are_marked_as_replay():
    info = rc.wazuh_aws_message(RECORD, "flaws_cloudtrail00.json.gz", "run1")["aws"]["log_info"]
    assert info["s3bucket"] == "pfa-replay:flaws.cloud"
    assert info["replay_run"] == "run1" and info["log_file"] == "flaws_cloudtrail00.json.gz"


def test_wodle_normalisation_rules():
    aws = rc.wazuh_aws_message(RECORD, "f", "r")["aws"]
    assert "errorCode" not in aws and "responseElements" not in aws      # None fields removed
    assert aws["resources"] == {"ARN": "arn:aws:ec2:us-west-2::snapshot/snap-1"}  # 1-element list -> value
    assert aws["requestParameters"] == {"string": "plain string"}         # dynamic field cast to dict


def test_original_record_is_not_modified():
    before = repr(RECORD)
    rc.wazuh_aws_message(RECORD, "f", "r")
    assert repr(RECORD) == before
