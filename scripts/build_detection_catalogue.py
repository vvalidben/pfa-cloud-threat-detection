"""Generate the detection catalogue, the ATT&CK coverage and the coverage matrix.

detections/metadata/DET-*.yml is the source of truth (as for docs/log-source-matrix.csv); test
results come from reports/detection-test-results.csv, itself generated from the evidence files by
`python scripts/test_detections.py report` (never typed by hand).
  detections/catalogue.csv        one row per detection: identity, logic, telemetry, ATT&CK, false
                                  positives, investigation, response, tests, stage reached (documented,
                                  implemented, deployed, tested, verified) with the evidence behind it
  detections/attack-coverage.csv  one row per ATT&CK technique named by a detection or by the threat
                                  model: highest stage reached by a covering detection, or gap
  detections/coverage-matrix.csv  detections x telemetry sources: alerting rules per source

Usage:
    python scripts/build_detection_catalogue.py          # regenerate the CSVs
    python scripts/build_detection_catalogue.py --check  # exit 1 if any is out of date (CI)
"""
from __future__ import annotations

import csv
import io
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
META_DIR = ROOT / "detections" / "metadata"
CATALOGUE = ROOT / "detections" / "catalogue.csv"
COVERAGE = ROOT / "detections" / "attack-coverage.csv"
MATRIX = ROOT / "detections" / "coverage-matrix.csv"
REPORT = ROOT / "reports" / "detection-test-results.csv"
THREAT_MODEL = ROOT / "docs" / "threat-model.md"

# ATT&CK Enterprise v20.1 (checked 2026-12-21 against MITRE's STIX data through pySigma).
# Static on purpose: the CSVs must regenerate identically offline (CI).
ATTACK_VERSION = "20.1"
TECHNIQUES = {
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1059.004": ("Command and Scripting Interpreter: Unix Shell", "Execution"),
    "T1069": ("Permission Groups Discovery", "Discovery"),
    "T1070.003": ("Indicator Removal: Clear Command History", "Stealth"),
    "T1071": ("Application Layer Protocol", "Command and Control"),
    "T1078": ("Valid Accounts", "Stealth, Persistence, Privilege Escalation, Initial Access"),
    "T1078.004": ("Valid Accounts: Cloud Accounts", "Stealth, Persistence, Privilege Escalation, Initial Access"),
    "T1087": ("Account Discovery", "Discovery"),
    "T1087.004": ("Account Discovery: Cloud Account", "Discovery"),
    "T1098": ("Account Manipulation", "Persistence, Privilege Escalation"),
    "T1098.001": ("Account Manipulation: Additional Cloud Credentials", "Persistence, Privilege Escalation"),
    "T1098.003": ("Account Manipulation: Additional Cloud Roles", "Persistence, Privilege Escalation"),
    "T1098.004": ("Account Manipulation: SSH Authorized Keys", "Persistence, Privilege Escalation"),
    "T1098.006": ("Account Manipulation: Additional Container Cluster Roles", "Persistence, Privilege Escalation"),
    "T1098.007": ("Account Manipulation: Additional Local or Domain Groups", "Persistence, Privilege Escalation"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1110.001": ("Brute Force: Password Guessing", "Credential Access"),
    "T1110.003": ("Brute Force: Password Spraying", "Credential Access"),
    "T1136.001": ("Create Account: Local Account", "Persistence"),
    "T1136.003": ("Create Account: Cloud Account", "Persistence"),
    "T1041": ("Exfiltration Over C2 Channel", "Exfiltration"),
    "T1496.001": ("Resource Hijacking: Compute Hijacking", "Impact"),
    "T1530": ("Data from Cloud Storage", "Collection"),
    "T1537": ("Transfer Data to Cloud Account", "Exfiltration"),
    "T1548.003": ("Abuse Elevation Control Mechanism: Sudo and Sudo Caching", "Privilege Escalation"),
    "T1550.001": ("Use Alternate Authentication Material: Application Access Token", "Lateral Movement"),
    "T1552.001": ("Unsecured Credentials: Credentials In Files", "Credential Access"),
    "T1552.007": ("Unsecured Credentials: Container API", "Credential Access"),
    "T1555.006": ("Credentials from Password Stores: Cloud Secrets Management Stores", "Credential Access"),
    "T1571": ("Non-Standard Port", "Command and Control"),
    "T1572": ("Protocol Tunneling", "Command and Control"),
    "T1578.002": ("Modify Cloud Compute Infrastructure: Create Cloud Instance", "Defense Impairment"),
    "T1580": ("Cloud Infrastructure Discovery", "Discovery"),
    "T1609": ("Container Administration Command", "Execution"),
    "T1610": ("Deploy Container", "Execution"),
    "T1611": ("Escape to Host", "Privilege Escalation"),
    "T1613": ("Container and Resource Discovery", "Discovery"),
    "T1619": ("Cloud Storage Object Discovery", "Discovery"),
    "T1649": ("Steal or Forge Authentication Certificates", "Credential Access"),
    "T1685": ("Disable or Modify Tools", "Defense Impairment"),
    "T1685.002": ("Disable or Modify Tools: Disable or Modify Cloud Log", "Defense Impairment"),
    "T1685.004": ("Disable or Modify Tools: Disable or Modify Linux Audit System Log", "Defense Impairment"),
    "T1685.006": ("Disable or Modify Tools: Clear Linux or Mac System Logs", "Defense Impairment"),
    "T1686": ("Disable or Modify System Firewall", "Defense Impairment"),
    "T1686.001": ("Disable or Modify System Firewall: Cloud Firewall", "Defense Impairment"),
}
# Pre-v20 ids still used by the threat model (Sprint 1) and by Wazuh's bundled ATT&CK data.
LEGACY = {"T1562.001": "T1685", "T1562.008": "T1685.002", "T1070.002": "T1685.006", "T1562.012": "T1685.004",
          "T1562.004": "T1686", "T1562.007": "T1686.001"}
STAGES = ["planned", "optional", "documented", "implemented", "deployed", "tested", "verified"]  # ascending
SOURCES = ["LS-01", "LS-02", "LS-05", "LS-06", "LS-07", "LS-10", "LS-12", "LS-14"]  # LS-15 replays LS-14

CATALOGUE_COLUMNS = [
    "detection_id", "detection_name", "status", "severity", "priority", "track",
    "primary_rule_id", "wazuh_rule_ids", "wazuh_levels", "log_source_ids", "log_sources",
    "description", "detection_logic", "required_fields", "attack_version", "attack_techniques",
    "attack_tactics", "legacy_techniques", "false_positives", "investigation", "response",
    "positive_tests", "negative_tests", "telemetry_required", "telemetry_missing", "tuning",
    "stage_documented", "stage_implemented", "stage_deployed", "stage_tested", "stage_verified", "fp_corpus",
    "validation_date", "logtest_result", "live_result",
    "sigma_rule", "wazuh_rule", "tests", "playbook", "superseded_by",
]
COVERAGE_COLUMNS = ["technique_id", "technique_name", "tactics", "legacy_ids", "threats", "coverage",
                    "detections", "planned_detections", "wazuh_rule_ids", "log_sources"]
MATRIX_COLUMNS = ["detection_id", "detection_name", "status", "severity", "tactics"] + SOURCES + ["alerting_rules", "telemetry_missing"]


def sort_key(det_id: str) -> tuple[int, str]:
    num = det_id.split("-", 1)[1]
    return (1, num) if num.startswith("A") else (0, f"{int(num):03d}")


def load() -> list[dict]:
    items = [yaml.safe_load(p.read_text(encoding="utf-8")) for p in META_DIR.glob("DET-*.yml")]
    return sorted(items, key=lambda m: sort_key(m["id"]))


def alerting_rules(det: str) -> list[tuple[str, str]]:
    path = ROOT / "detections" / "rules" / "wazuh" / f"{det}.xml"
    if not path.exists():
        return []
    text = path.read_text(encoding="utf-8")
    if re.search(r"<!(DOCTYPE|ENTITY)", text, re.I):
        raise SystemExit(f"{path.name}: DOCTYPE/ENTITY not allowed")
    tree = ET.fromstring(f"<root>{text}</root>")  # repository file, entity-free (checked above)

    def alerting(r):  # expected-activity / context rules (groups pfa_expected, pfa_context) are not alerts
        groups = set((r.findtext("group") or "").replace(" ", "").split(","))
        return int(r.get("level", "0")) > 0 and not groups & {"pfa_expected", "pfa_context"}
    return [(r.get("id"), r.get("level")) for r in tree.iter("rule") if alerting(r)]


def evidence() -> dict[tuple[str, str], list[str]]:
    out: dict[tuple[str, str], list[str]] = {}
    if REPORT.exists():
        for r in csv.DictReader(REPORT.open(encoding="utf-8")):
            out.setdefault((r["detection"], r["stage"]), []).append(r["verdict"])
    return out


def stage_cell(ev: dict, det: str, stage: str) -> str:
    v = ev.get((det, stage))
    if not v:
        return "not run"
    passed = sum(x == "PASS" for x in v)
    return f"yes ({passed}/{len(v)})" if passed == len(v) else f"no ({passed}/{len(v)} pass)"


def rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix() if path.exists() else ""


def catalogue_row(m: dict, ev: dict) -> list[str]:
    join = "; ".join
    det = m["id"]
    rules = alerting_rules(det)
    val = m.get("validation") or {}
    tests = m.get("tests") or {}
    tel = m.get("telemetry") or {}
    rid = m["wazuh"]["rule_id"]
    rank = STAGES.index(m["status"]) if m["status"] in STAGES else -1
    return [
        det, m["name"], m["status"], m.get("severity", ""), m["priority"], m["track"],
        "" if rid is None else str(rid), join(r for r, _ in rules), join(lv for _, lv in rules),
        join(m["log_sources"]["ids"]), join(m["log_sources"]["names"]),
        " ".join(m.get("description", "").split()), " ".join(m["logic"].split()), join(m["key_fields"]),
        m["attack"].get("version", ""), join(m["attack"]["techniques"]), join(m["attack"]["tactics"]),
        join(m["attack"].get("legacy_techniques", [])), " ".join(m["false_positives"].split()),
        " | ".join(m.get("investigation", [])), " | ".join(m.get("response", [])),
        " | ".join(tests.get("positive", [])), " | ".join(tests.get("negative", [])),
        " | ".join(tel.get("required", [])), " | ".join(tel.get("missing", [])), " | ".join(m.get("tuning", [])),
        "yes" if rank >= 2 else "no", "yes" if rank >= 3 and rules else "no",
        stage_cell(ev, det, "deployed"), stage_cell(ev, det, "tested"), stage_cell(ev, det, "verified"),
        "; ".join(sorted(set(ev.get((det, "fp-corpus"), [])))) or "not run",
        val.get("date", ""), val.get("logtest", ""), val.get("live", ""),
        rel(ROOT / "detections" / "rules" / "sigma" / f"{det}.yml"),
        rel(ROOT / "detections" / "rules" / "wazuh" / f"{det}.xml"),
        rel(ROOT / "tests" / "detections" / det), m["playbook"], m.get("superseded_by", ""),
    ]


def threat_techniques() -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for line in THREAT_MODEL.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^\| (TM-\d\d) \|", line)
        if m:
            for tech in re.findall(r"T\d{4}(?:\.\d{3})?", line):
                out.setdefault(LEGACY.get(tech, tech), set()).add(m.group(1))
    return out


def coverage_rows(metas: list[dict]) -> list[list[str]]:
    threats = threat_techniques()
    techs = set(threats)
    live = [m for m in metas if m["status"] != "deprecated"]
    for m in live:
        techs |= {LEGACY.get(t, t) for t in m["attack"]["techniques"]}
    unknown = sorted(t for t in techs if t not in TECHNIQUES)
    if unknown:
        raise SystemExit(f"add these techniques to TECHNIQUES (ATT&CK {ATTACK_VERSION}): {unknown}")
    rows = []
    for tech in sorted(techs, key=lambda t: (t.split(".")[0], t)):
        covering = [m for m in live if tech in {LEGACY.get(t, t) for t in m["attack"]["techniques"]}]
        built = [m for m in covering if STAGES.index(m["status"]) >= STAGES.index("implemented")]
        planned = [m for m in covering if m not in built]
        if built:
            level = max((m["status"] for m in built), key=STAGES.index)
        elif planned:
            level = "planned"
        else:
            level = "gap"
        rules = sorted({r for m in built for r, _ in alerting_rules(m["id"])})
        sources = sorted({s for m in built for s in m["log_sources"]["ids"]})
        name, tactics = TECHNIQUES[tech]
        rows.append([tech, name, tactics, "; ".join(sorted(k for k, v in LEGACY.items() if v == tech)),
                     "; ".join(sorted(threats.get(tech, []))), level,
                     "; ".join(f"{m['id']} ({m['status']})" for m in built), "; ".join(m["id"] for m in planned),
                     "; ".join(rules), "; ".join(sources)])
    return rows


def matrix_rows(metas: list[dict]) -> list[list[str]]:
    rows = []
    for m in metas:
        if m["status"] in ("deprecated", "planned", "optional"):
            continue
        alerting = {r for r, _ in alerting_rules(m["id"])}
        per = {s: 0 for s in SOURCES}
        for v in m["wazuh"].get("variants", []):
            src = "LS-14" if v["source"] == "LS-15" else v["source"]
            if str(v["rule_id"]) in alerting and src in per:
                per[src] += 1
        rows.append([m["id"], m["name"], m["status"], m.get("severity", ""), "; ".join(m["attack"]["tactics"])]
                    + [str(per[s]) if per[s] else "" for s in SOURCES]
                    + [str(len(alerting)), " | ".join((m.get("telemetry") or {}).get("missing", []))])
    return rows


def render(columns: list[str], rows: list[list[str]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(columns)
    writer.writerows(rows)
    return buf.getvalue()


def main() -> int:
    metas = load()
    ev = evidence()
    outputs = {CATALOGUE: render(CATALOGUE_COLUMNS, [catalogue_row(m, ev) for m in metas]),
               COVERAGE: render(COVERAGE_COLUMNS, coverage_rows(metas)),
               MATRIX: render(MATRIX_COLUMNS, matrix_rows(metas))}
    if "--check" in sys.argv:
        stale = [p for p, text in outputs.items() if (p.read_text(encoding="utf-8") if p.exists() else "") != text]
        for p in stale:
            print(f"{rel(p) or p.name} is out of date; run: python scripts/build_detection_catalogue.py")
        if not stale:
            print("detection catalogue, ATT&CK coverage and coverage matrix up to date")
        return 1 if stale else 0
    for path, text in outputs.items():
        path.write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {rel(path)} ({text.count(chr(10)) - 1} rows)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
