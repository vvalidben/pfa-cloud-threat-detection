#!/usr/bin/env python3
"""Replay real CloudTrail records from a public dataset into the SIEM (LS-15).

The optional AWS track is not activated (DEC-001), so real AWS control-plane events
come from the public flaws.cloud CloudTrail dataset (Summit Route): about 1.9 million
genuine CloudTrail records produced by real attackers against a deliberately
vulnerable AWS account.

Each record is wrapped exactly as the Wazuh aws-s3 module wraps CloudTrail
(`{"integration": "aws", "aws": {...record, "source": "cloudtrail", "log_info": ...}}`,
same field normalisation as wodles/aws/buckets_s3/cloudtrail.py), so Wazuh's built-in
AWS decoders and rules (0350-amazon_rules.xml) process them as they would process
live CloudTrail. `aws.log_info.s3bucket = "pfa-replay:flaws.cloud"` and
`aws.log_info.replay_run` mark every replayed event: it can never be mistaken for
live AWS activity.

    python scripts/replay-cloudtrail.py --limit 2000 --verify

Input (untrusted download, outside the repo):
    C:\\pfa-lab\\datasets\\flaws-cloudtrail\\flaws_cloudtrail_logs.tar
    https://summitroute.com/downloads/flaws_cloudtrail_logs.tar (SHA-256 below)
Output (read by the manager, mounted read-only at /var/pfa/replay):
    C:\\pfa-lab\\replay\\cloudtrail-replay.json  (one JSON object per line, appended)
"""
from __future__ import annotations

import argparse
import copy
import datetime as dt
import gzip
import hashlib
import importlib.util
import json
import re
import secrets
import sys
import tarfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATASET = Path(r"C:\pfa-lab\datasets\flaws-cloudtrail\flaws_cloudtrail_logs.tar")
DATASET_SHA256 = "f26c2b8da56bb00d695a57f00f86208117582b9216bb52424d68e718ca2a96aa"
OUTPUT = Path(r"C:\pfa-lab\replay\cloudtrail-replay.json")
REPLAY_BUCKET = "pfa-replay:flaws.cloud"
# Same list as wodles/aws/buckets_s3/cloudtrail.py (Wazuh 4.14.11).
DYNAMIC_FIELDS = ("additionalEventData", "responseElements", "requestParameters")


# --------------------------------------------------------------------------- wodle-equivalent formatting
def _single_element_lists_to_values(obj: dict) -> None:
    for name, value in list(obj.items()):
        if isinstance(value, list) and len(value) == 1:
            obj[name] = value[0]
        elif isinstance(value, dict):
            _single_element_lists_to_values(obj[name])


def _remove_none(obj: dict) -> None:
    for key, value in list(obj.items()):
        if isinstance(value, dict):
            _remove_none(value)
        elif value is None:
            del obj[key]


def wazuh_aws_message(record: dict, log_file: str, run_id: str) -> dict:
    """Wrap one CloudTrail record like AWSCloudTrailBucket.get_alert_msg + reformat_msg."""
    event = dict(copy.deepcopy(record), source="cloudtrail")
    _remove_none(event)
    msg = {"integration": "aws",
           "aws": {"log_info": {"aws_account_alias": "", "log_file": log_file,
                                "s3bucket": REPLAY_BUCKET, "replay_run": run_id}}}
    msg["aws"].update(event)
    msg["aws"]["aws_account_id"] = record.get("recipientAccountId", "")
    _single_element_lists_to_values(msg)
    src = msg["aws"].get("sourceIPAddress")
    if isinstance(src, str) and re.match(r"\d+\.\d+.\d+.\d+", src):
        msg["aws"]["source_ip_address"] = src
    if "tags" in msg["aws"] and not isinstance(msg["aws"]["tags"], dict):
        msg["aws"]["tags"] = {"value": msg["aws"]["tags"]}
    for field in DYNAMIC_FIELDS:
        if field in msg["aws"] and not isinstance(msg["aws"][field], dict):
            msg["aws"][field] = {"string": str(msg["aws"][field])}
    params = msg["aws"].get("requestParameters")
    if isinstance(params, dict) and isinstance(params.get("disableApiTermination"), bool):
        params["disableApiTermination"] = {"value": params["disableApiTermination"]}
    return msg


def iter_records(tar_path: Path, member_index: int):
    """Yield (member name, record) from one .json.gz member of the dataset tar."""
    with tarfile.open(tar_path) as tar:
        members = sorted((m for m in tar.getmembers() if m.isfile() and m.name.endswith(".json.gz")),
                         key=lambda m: m.name)
        member = members[member_index]
        with tar.extractfile(member) as raw, gzip.open(raw, "rt", encoding="utf-8") as fh:
            data = json.load(fh)
        for record in data.get("Records", []):
            yield Path(member.name).name, record


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------- SIEM check
def verify_in_siem(run_id: str, replayed: int, wait: float) -> int:
    spec = importlib.util.spec_from_file_location("pfa_siem", ROOT / "scripts" / "siem.py")
    siem = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(siem)
    env = siem.load_env()
    viewer = ("pfa-viewer", env["WAZUH_VIEWER_PASSWORD"])
    query = {"size": 3, "track_total_hits": True,
             "_source": ["timestamp", "rule.id", "rule.description", "data.aws.eventName", "data.aws.eventTime",
                         "data.aws.sourceIPAddress", "data.aws.errorCode"],
             "query": {"term": {"data.aws.log_info.replay_run": run_id}},
             "aggs": {"rules": {"terms": {"field": "rule.id", "size": 15}}}}
    start, total, body = time.time(), 0, {}
    while time.time() - start < wait:
        status, body = siem.http("POST", f"{siem.INDEXER}/wazuh-alerts-*/_search", *viewer, body=query)
        new_total = body.get("hits", {}).get("total", {}).get("value", 0) if status == 200 else 0
        if new_total and new_total == total:  # stable: ingestion of this run finished
            break
        total = new_total
        time.sleep(15)
    print(f"SIEM: {total} alert(s) of replay run {run_id} in wazuh-alerts-* "
          f"(from {replayed} replayed records; only events matching an AWS rule of level >= 3 become alerts)")
    for bucket in body.get("aggregations", {}).get("rules", {}).get("buckets", []):
        print(f"  rule {bucket['key']}: {bucket['doc_count']}")
    for hit in body.get("hits", {}).get("hits", []):
        print("  example:", json.dumps(hit["_source"])[:300])
    print("VERDICT:", "VERIFIED: real CloudTrail events are searchable in the SIEM" if total
          else "NOT VERIFIED: no replayed event found in the SIEM")
    return 0 if total else 2


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path, default=DATASET)
    ap.add_argument("--member", type=int, default=0, help="which .json.gz file of the tar (0-19)")
    ap.add_argument("--limit", type=int, default=2000, help="records to replay (bounded: disk/RAM budget)")
    ap.add_argument("--output", type=Path, default=OUTPUT)
    ap.add_argument("--verify", action="store_true", help="then check the events are searchable in the SIEM")
    ap.add_argument("--wait", type=float, default=300)
    args = ap.parse_args()

    if not args.dataset.exists():
        print(f"dataset missing: {args.dataset}\n  download: https://summitroute.com/downloads/flaws_cloudtrail_logs.tar")
        return 1
    digest = sha256(args.dataset)
    if digest != DATASET_SHA256:
        print(f"refusing: dataset SHA-256 {digest} != pinned {DATASET_SHA256}")
        return 1
    run_id = secrets.token_hex(6)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    first = last = None
    with args.output.open("a", encoding="utf-8", newline="\n") as out:
        for log_file, record in iter_records(args.dataset, args.member):
            out.write(json.dumps(wazuh_aws_message(record, log_file, run_id), separators=(",", ":")) + "\n")
            count += 1
            first = first or record.get("eventTime")
            last = record.get("eventTime")
            if count >= args.limit:
                break
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    print(f"{stamp} replay run {run_id}: {count} CloudTrail records (eventTime {first} .. {last}) "
          f"appended to {args.output}")
    return verify_in_siem(run_id, count, args.wait) if args.verify else 0


if __name__ == "__main__":
    sys.exit(main())
