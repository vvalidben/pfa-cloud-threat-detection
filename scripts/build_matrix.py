"""Generate docs/log-source-matrix.csv from detections/metadata/DET-*.yml.

The YAML metadata files are the source of truth; the CSV is a generated view
for reviewers and the report.

Usage:
    python scripts/build_matrix.py          # regenerate the CSV
    python scripts/build_matrix.py --check  # exit 1 if the CSV is out of date (CI)
"""
from __future__ import annotations

import csv
import io
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
META_DIR = ROOT / "detections" / "metadata"
CSV_PATH = ROOT / "docs" / "log-source-matrix.csv"

COLUMNS = [
    "detection_id", "detection_name", "priority", "track", "threat_ids", "attack_technique_ids",
    "attack_tactics", "log_source_ids", "log_sources", "producer", "collection_path", "transport",
    "format", "key_fields", "detection_logic", "decoder", "wazuh_rule_id", "wazuh_level",
    "lab_precondition", "test_procedure", "false_positive_notes", "playbook", "status",
]


def sort_key(det_id: str) -> tuple[int, str]:
    """DET-01..DET-99 first, then DET-A1..DET-A9."""
    num = det_id.split("-", 1)[1]
    return (1, num) if num.startswith("A") else (0, f"{int(num):03d}")


def load_metadata() -> list[dict]:
    items = [yaml.safe_load(p.read_text(encoding="utf-8")) for p in META_DIR.glob("DET-*.yml")]
    return sorted(items, key=lambda m: sort_key(m["id"]))


def to_row(m: dict) -> list[str]:
    join = "; ".join
    rule_id = m["wazuh"]["rule_id"]
    return [
        m["id"], m["name"], m["priority"], m["track"], join(m["threats"]),
        join(m["attack"]["techniques"]), join(m["attack"]["tactics"]),
        join(m["log_sources"]["ids"]), join(m["log_sources"]["names"]),
        m["collection"]["producer"], m["collection"]["path"], m["collection"]["transport"],
        m["collection"]["format"], join(m["key_fields"]), m["logic"], m["decoder"],
        "n/a" if rule_id is None else str(rule_id), str(m["wazuh"]["level"]),
        m["lab_precondition"], m["test_procedure"], m["false_positives"], m["playbook"], m["status"],
    ]


def render() -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(COLUMNS)
    for m in load_metadata():
        writer.writerow(to_row(m))
    return buf.getvalue()


def main() -> int:
    expected = render()
    if "--check" in sys.argv:
        current = CSV_PATH.read_text(encoding="utf-8") if CSV_PATH.exists() else ""
        if current != expected:
            print("docs/log-source-matrix.csv is out of date; run: python scripts/build_matrix.py")
            return 1
        print("log-source matrix up to date")
        return 0
    CSV_PATH.write_text(expected, encoding="utf-8", newline="\n")
    print(f"wrote {CSV_PATH.relative_to(ROOT).as_posix()} ({expected.count(chr(10)) - 1} detections)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
