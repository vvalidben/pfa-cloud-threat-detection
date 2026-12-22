"""Local and CI validation for the repository.

Usage:
    python scripts/validate.py              # all checks; skips tools that are not installed
    python scripts/validate.py --fast       # dependency-light checks only (pre-commit)
    python scripts/validate.py --strict     # missing tools are failures (CI)
    python scripts/validate.py --only hygiene,detections
    python scripts/validate.py --skip terraform,ansible

Checks:
  fast:  hygiene, secrets, env, csv, diagrams, matrix, detections, allowlist
  tools: yamllint, sigma, terraform, ansible
"""
from __future__ import annotations

import argparse
import csv
import importlib.util
import ipaddress
import json
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
MAX_FILE_BYTES = 1024 * 1024

# --------------------------------------------------------------------------- #
# Result plumbing
# --------------------------------------------------------------------------- #


@dataclass
class Result:
    status: str  # PASS | FAIL | SKIP
    detail: str = ""


class MissingTool(Exception):
    pass


def have_module(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


def need_module(name: str) -> None:
    if not have_module(name):
        raise MissingTool(f"python module '{name}' not installed (pip install -r requirements-dev.txt)")


def run(cmd: list[str], cwd: Path = ROOT) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False)


def candidate_files() -> list[str]:
    """Files that are tracked or would be added (untracked and not ignored)."""
    out = run(["git", "ls-files", "--cached", "--others", "--exclude-standard"])
    if out.returncode != 0:
        raise RuntimeError("not a git repository or git not available")
    return sorted({line for line in out.stdout.splitlines() if line and (ROOT / line).exists()})


# --------------------------------------------------------------------------- #
# Fast checks (stdlib + PyYAML/jsonschema)
# --------------------------------------------------------------------------- #

FORBIDDEN = [
    (r"(^|/)\.env$", ".env file"),
    (r"(^|/)\.env\.(?!example$)[^/]+$", ".env variant"),
    (r"\.tfstate(\.|$)", "Terraform state"),
    (r"(^|/)\.terraform/", "Terraform working dir"),
    (r"\.tfvars$", "Terraform variables (use *.tfvars.example)"),
    (r"\.tfplan$", "Terraform plan"),
    (r"\.(pem|key|p12|pfx|jks|csr)$", "key or certificate material"),
    (r"(^|/)id_(rsa|ed25519|ecdsa)", "SSH private key"),
    (r"(^|/)[^/]*kubeconfig[^/]*$", "kubeconfig"),
    (r"(^|/)client\.keys$", "Wazuh agent keys"),
    (r"(^|/)authd\.pass$", "Wazuh enrollment password"),
    (r"\.(pcap|pcapng|evtx)$", "packet capture / event log"),
    (r"(^|/)\.vagrant/", "Vagrant state"),
    (r"\.(vhdx?|vmdk|iso|qcow2|box)$", "VM disk image"),
    (r"(^|/)reports/raw/", "raw report output"),
]
LOG_PATTERN = re.compile(r"\.(log|jsonl)$")
REQUIRED_IGNORES = [".env", "*.tfstate", ".terraform/", "*.tfvars", "*.log", "*.pem", "client.keys", ".vagrant/"]


def hygiene_violations(paths: list[str], sizes: dict[str, int] | None = None) -> list[str]:
    """Return human-readable violations for a list of repo-relative paths."""
    problems = []
    for p in paths:
        for pattern, what in FORBIDDEN:
            if re.search(pattern, p):
                problems.append(f"{p}: {what} must never be committed")
        if LOG_PATTERN.search(p) and not p.startswith("tests/"):
            problems.append(f"{p}: logs are only allowed as synthetic fixtures under tests/")
        if sizes and sizes.get(p, 0) > MAX_FILE_BYTES:
            problems.append(f"{p}: larger than 1 MB")
    return problems


def check_hygiene() -> Result:
    files = candidate_files()
    sizes = {f: (ROOT / f).stat().st_size for f in files}
    problems = hygiene_violations(files, sizes)
    ignore_text = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    for pattern in REQUIRED_IGNORES:
        if pattern not in ignore_text:
            problems.append(f".gitignore is missing required pattern '{pattern}'")
    if (ROOT / ".env").exists() and run(["git", "check-ignore", "-q", ".env"]).returncode != 0:
        problems.append(".env exists and is NOT git-ignored")
    if problems:
        return Result("FAIL", "; ".join(problems))
    return Result("PASS", f"{len(files)} committable files clean")


SECRET_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS access key id"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "private key"),
    (re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"), "Telegram bot token"),
    (re.compile(r"ghp_[A-Za-z0-9]{36}"), "GitHub token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "Slack token"),
]
SECRET_ALLOW = ("AKIAIOSFODNN7EXAMPLE",)
SECRET_SCAN_SKIP = ("scripts/validate.py", "tests/tooling/")


def secret_findings(path: str, text: str) -> list[str]:
    findings = []
    for regex, what in SECRET_PATTERNS:
        for match in regex.finditer(text):
            if match.group(0) not in SECRET_ALLOW:
                findings.append(f"{path}: possible {what}")
    return findings


def check_secrets() -> Result:
    findings = []
    for f in candidate_files():
        if f.startswith(SECRET_SCAN_SKIP):
            continue
        try:
            text = (ROOT / f).read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        findings += secret_findings(f, text)
    if findings:
        return Result("FAIL", "; ".join(findings) + " (full scan: gitleaks in pre-commit/CI)")
    return Result("PASS", "no high-signal secrets (gitleaks runs in pre-commit and CI)")


SECRET_KEY_NAMES = re.compile(r"(PASSWORD|SECRET|TOKEN|API_KEY|ENCRYPTION_KEY|SECRET_KEY)$")


def check_env() -> Result:
    problems, seen = [], set()
    for n, line in enumerate((ROOT / ".env.example").read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if "=" not in line:
            problems.append(f"line {n}: not KEY=VALUE")
            continue
        key, value = (s.strip() for s in line.split("=", 1))
        if key in seen:
            problems.append(f"duplicate key {key}")
        seen.add(key)
        if SECRET_KEY_NAMES.search(key) and value not in ("", "CHANGE_ME"):
            problems.append(f"{key} must be CHANGE_ME or empty in .env.example")
    if problems:
        return Result("FAIL", "; ".join(problems))
    return Result("PASS", f"{len(seen)} keys, secrets are placeholders")


def _csv_check(path: Path) -> str | None:
    rows = list(csv.reader(path.open(encoding="utf-8")))
    header, body = rows[0], rows[1:]
    bad = [r[0] for r in body if len(r) != len(header)]
    ids = [r[0] for r in body]
    dups = sorted({i for i in ids if ids.count(i) > 1})
    if bad or dups:
        return f"{path.name}: bad rows {bad}, duplicate ids {dups}"
    return None


def check_csv() -> Result:
    paths = [ROOT / "docs/requirements-traceability.csv", ROOT / "docs/log-source-matrix.csv",
             ROOT / "detections/catalogue.csv", ROOT / "detections/attack-coverage.csv"]
    errors = [e for e in (_csv_check(p) for p in paths) if e]
    return Result("FAIL", "; ".join(errors)) if errors else Result("PASS", f"{len(paths)} CSV files well-formed")


def _script_check(script: str) -> Result:
    out = run([sys.executable, f"scripts/{script}", "--check"])
    detail = (out.stdout + out.stderr).strip().splitlines()
    return Result("PASS" if out.returncode == 0 else "FAIL", detail[-1] if detail else "")


def check_diagrams() -> Result:
    return _script_check("sync_diagrams.py")


def check_matrix() -> Result:
    need_module("yaml")
    matrix = _script_check("build_matrix.py")
    if matrix.status != "PASS":
        return matrix
    catalogue = _script_check("build_detection_catalogue.py")
    if catalogue.status != "PASS":
        return catalogue
    return Result("PASS", f"{matrix.detail}; {catalogue.detail}")


def _ids_from_doc(doc: str, pattern: str) -> set[str]:
    text = (ROOT / "docs" / doc).read_text(encoding="utf-8")
    return set(re.findall(rf"^\| ({pattern}) \|", text, re.M))


def check_detections() -> Result:
    need_module("yaml")
    need_module("jsonschema")
    import jsonschema
    import yaml

    schema = json.loads((ROOT / "detections/metadata/schema.json").read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)
    threats = _ids_from_doc("threat-model.md", r"TM-\d\d")
    sources = _ids_from_doc("architecture.md", r"LS-\d\d")
    problems, rule_ids, metas = [], {}, {}

    for path in sorted((ROOT / "detections/metadata").glob("DET-*.yml")):
        meta = yaml.safe_load(path.read_text(encoding="utf-8"))
        for err in validator.iter_errors(meta):
            problems.append(f"{path.name}: {'/'.join(map(str, err.path)) or '<root>'}: {err.message}")
        det = meta.get("id")
        if det != path.stem:
            problems.append(f"{path.name}: id '{det}' does not match file name")
        metas[det] = meta
        rid = (meta.get("wazuh") or {}).get("rule_id")
        if rid is not None:
            if rid in rule_ids:
                problems.append(f"{det}: Wazuh rule id {rid} already used by {rule_ids[rid]}")
            rule_ids[rid] = det
        problems += [f"{det}: unknown threat {t}" for t in meta.get("threats", []) if t not in threats]
        problems += [f"{det}: unknown log source {s}"
                     for s in (meta.get("log_sources") or {}).get("ids", []) if s not in sources]
        if meta.get("status") in ("implemented", "deployed", "tested", "verified"):
            problems += _implemented_files(det, meta, yaml)

    for folder, suffix in (("detections/rules/sigma", ".yml"), ("detections/rules/wazuh", ".xml")):
        for f in (ROOT / folder).glob(f"*{suffix}") if (ROOT / folder).exists() else []:
            if f.stem not in metas:
                problems.append(f"{folder}/{f.name}: no matching metadata file")
    problems += _rule_id_collisions()
    problems += _regex_flavour()
    problems += _parent_order()
    problems += _status_backed_by_evidence(metas)

    if problems:
        return Result("FAIL", "; ".join(problems[:15]) + (" …" if len(problems) > 15 else ""))
    implemented = sum(m["status"] in ("implemented", "deployed", "tested", "verified") for m in metas.values())
    return Result("PASS", f"{len(metas)} detections ({implemented} implemented), rule ids unique")


def _status_backed_by_evidence(metas: dict) -> list[str]:
    """A status may not claim more than reports/detection-test-results.csv (generated from the
    evidence files) proves: deployed -> every deployment row PASS, tested -> every logtest row
    PASS, verified -> every live row PASS."""
    report = ROOT / "reports" / "detection-test-results.csv"
    rows: dict[tuple[str, str], list[str]] = {}
    if report.exists():
        with report.open(encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                rows.setdefault((r["detection"], r["stage"]), []).append(r["verdict"])
    needs = {"deployed": ["deployed"], "tested": ["deployed", "tested"], "verified": ["deployed", "tested", "verified"]}
    problems = []
    for det, meta in metas.items():
        for stage in needs.get(meta.get("status"), []):
            verdicts = rows.get((det, stage))
            if not verdicts:
                problems.append(f"{det}: status {meta['status']} but no '{stage}' evidence in reports/detection-test-results.csv")
            elif any(v != "PASS" for v in verdicts):
                problems.append(f"{det}: status {meta['status']} but '{stage}' evidence has non-PASS rows")
    return problems


def _wazuh_rules(path: Path) -> list[ET.Element]:
    text = path.read_text(encoding="utf-8")
    if re.search(r"<!(DOCTYPE|ENTITY)", text, re.I):
        raise ValueError("DOCTYPE/ENTITY declarations are not allowed")
    return list(ET.fromstring(f"<root>{text}</root>").iter("rule"))


def _rule_id_collisions() -> list[str]:
    """A detection rule id must be unique across detections AND the ingestion/visibility/tuning
    rules (config/siem/wazuh/rules): the Sprint 1 plan reused ids that Sprints 4-6 took."""
    seen: dict[str, str] = {}
    problems = []
    files = sorted((ROOT / "config/siem/wazuh/rules").glob("*.xml")) + sorted((ROOT / "detections/rules/wazuh").glob("*.xml"))
    for f in files:
        try:
            rules = _wazuh_rules(f)
        except (ValueError, ET.ParseError):
            continue  # reported by the per-detection check
        for r in rules:
            rid = r.get("id")
            if rid in seen:
                problems.append(f"rule id {rid} defined in {seen[rid]} and {f.name}")
            seen[rid] = f.name
    return problems


def _regex_flavour() -> list[str]:
    """Wazuh's default regex (OS_Regex/OS_Match) has no alternation inside a group: a field such
    as ^(a|b)$ without type="pcre2" makes analysisd refuse the WHOLE ruleset file (rule 100172 stopped
    the manager for 10 minutes on 2026-12-21, Sprint 9)."""
    problems = []
    files = sorted((ROOT / "config/siem/wazuh/rules").glob("*.xml")) + sorted((ROOT / "detections/rules/wazuh").glob("*.xml"))
    for f in files:
        try:
            rules = _wazuh_rules(f)
        except (ValueError, ET.ParseError):
            continue
        for r in rules:
            for el in r:
                if el.tag in ("field", "match", "regex", "url", "user", "program_name", "hostname", "location", "action", "status") \
                        and el.get("type") != "pcre2" and re.search(r"\([^()]*\|[^()]*\)", el.text or ""):
                    problems.append(f"{f.name} rule {r.get('id')}: <{el.tag}> uses (a|b) without type=\"pcre2\" (analysisd refuses the file)")
    return problems


def _parent_order() -> list[str]:
    """A child rule placed BEFORE its parent (if_sid) in the same file loads without any error but never matches
    (Sprint 11: DET-15 101156 was silently ignored until moved below 101152)."""
    problems = []
    files = sorted((ROOT / "config/siem/wazuh/rules").glob("*.xml")) + sorted((ROOT / "detections/rules/wazuh").glob("*.xml"))
    for f in files:
        try:
            rules = _wazuh_rules(f)
        except (ValueError, ET.ParseError):
            continue
        pos = {r.get("id"): i for i, r in enumerate(rules)}
        for i, r in enumerate(rules):
            for parent in re.split(r"[,\s]+", (r.findtext("if_sid") or "").strip()):
                if parent in pos and pos[parent] > i:
                    problems.append(f"{f.name} rule {r.get('id')}: parent {parent} is defined later in the file (the child never matches)")
    return problems


def _sigma_docs(path: Path, yaml) -> list[dict]:
    return [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d]


def _implemented_files(det: str, meta: dict, yaml) -> list[str]:
    problems = []
    sigma = ROOT / "detections/rules/sigma" / f"{det}.yml"
    wazuh = ROOT / "detections/rules/wazuh" / f"{det}.xml"
    tests = ROOT / "tests/detections" / det
    alerting: set[str] = set()
    if not sigma.exists():
        problems.append(f"{det}: missing {sigma.relative_to(ROOT).as_posix()}")
    else:
        # one document per log source (+ correlation rules): at least one detection rule
        docs = _sigma_docs(sigma, yaml)
        if not any("logsource" in d and "detection" in d for d in docs):
            problems.append(f"{det}: Sigma file has no rule with logsource + detection")
        for d in docs:
            if "title" not in d or not ({"logsource", "detection"} <= d.keys() or "correlation" in d):
                problems.append(f"{det}: Sigma document '{d.get('title', '?')}' lacks title/logsource/detection")
        tags = {t.lower() for d in docs for t in d.get("tags", [])}
        for tech in meta["attack"]["techniques"]:
            if f"attack.{tech.lower()}" not in tags:
                problems.append(f"{det}: Sigma tags miss attack.{tech.lower()}")
    if not wazuh.exists():
        problems.append(f"{det}: missing {wazuh.relative_to(ROOT).as_posix()}")
    else:
        xml_text = wazuh.read_text(encoding="utf-8")
        if re.search(r"<!(DOCTYPE|ENTITY)", xml_text, re.I):
            # Wazuh rules never need DTDs; refusing them blocks XXE / entity-expansion attacks.
            return problems + [f"{det}: Wazuh XML must not contain DOCTYPE/ENTITY declarations"]
        try:
            rules = _wazuh_rules(wazuh)
            ids = {int(r.get("id")) for r in rules if r.get("id")}
            if meta["wazuh"]["rule_id"] not in ids:
                problems.append(f"{det}: Wazuh XML has no rule id {meta['wazuh']['rule_id']}")
            declared = {(v["rule_id"], v["level"]) for v in meta["wazuh"].get("variants", [])}
            actual = {(int(r.get("id")), int(r.get("level", "0"))) for r in rules}
            if declared != actual:
                problems.append(f"{det}: metadata variants {sorted(declared ^ actual)} differ from the Wazuh XML")
            block = range(meta["wazuh"]["rule_id"] // 10 * 10, meta["wazuh"]["rule_id"] // 10 * 10 + 10)
            problems += [f"{det}: rule id {i} outside its block {block.start}-{block.stop - 1}" for i in ids if i not in block]
            def _alerting(r: ET.Element) -> bool:  # expected-activity / context rules keep visibility only
                groups = set((r.findtext("group") or "").replace(" ", "").split(","))
                return int(r.get("level", "0")) > 0 and not groups & {"pfa_expected", "pfa_context"}

            for r in rules:
                if _alerting(r):
                    if not (r.findtext("description") or "").startswith(det):
                        problems.append(f"{det}: rule {r.get('id')} description must start with '{det}'")
                    if r.find("mitre") is None:
                        problems.append(f"{det}: rule {r.get('id')} has no <mitre>")
            alerting = {r.get("id") for r in rules if _alerting(r)}
        except (ValueError, ET.ParseError) as exc:
            problems.append(f"{det}: Wazuh XML rejected ({exc})")
    covered = set()
    for kind in ("positive", "negative"):
        files = list(tests.glob(f"{kind}.*"))
        if not files:
            problems.append(f"{det}: missing tests/detections/{det}/{kind}.*")
            continue
        try:
            cases = json.loads(files[0].read_text(encoding="utf-8")).get("cases", [])
        except (ValueError, AttributeError) as exc:
            problems.append(f"{det}: {files[0].name} is not a test-case file ({exc})")
            continue
        if not cases:
            problems.append(f"{det}: {files[0].name} has no cases")
        for case in cases:
            if not case.get("events") or not case.get("expect") or not case.get("origin"):
                problems.append(f"{det}: case '{case.get('name', '?')}' needs events, expect and origin")
            if kind == "positive":
                covered |= set(case.get("expect", []))
            elif set(case.get("expect", [])) & alerting:
                problems.append(f"{det}: negative case '{case.get('name', '?')}' expects an alerting rule")
    problems += [f"{det}: alerting rule {r} has no positive test case" for r in sorted(alerting - covered)]
    return problems


def allowlist_violations(data: dict) -> list[str]:
    problems = []
    lab = ipaddress.ip_network(data["lab_cidr"])
    # ipaddress.is_private also accepts documentation/reserved ranges; require RFC 1918.
    rfc1918 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
    if not any(lab.subnet_of(net) for net in rfc1918):
        problems.append(f"lab_cidr {lab} is not a private range (RFC 1918)")
    never = {ipaddress.ip_address(ip) for ip in data.get("never_target", [])}
    for required in ("10.10.10.1", "10.10.10.66"):
        if ipaddress.ip_address(required) not in never:
            problems.append(f"never_target must include {required}")
    allowed = set()
    for host in data.get("hosts", []):
        ip = ipaddress.ip_address(host["ip"])
        if ip not in lab:
            problems.append(f"{host['name']} {ip} is outside {lab}")
        if ip in never:
            problems.append(f"{host['name']} {ip} is in never_target")
        allowed.add(str(ip))
    for section, key in (("kubernetes", "api"), ("minio", "endpoint")):
        url = (data.get(section) or {}).get(key, "")
        host = re.sub(r"^\w+://", "", url).split(":")[0].split("/")[0]
        if host and host not in allowed:
            problems.append(f"{section}.{key} host {host} is not an allow-listed host")
    k8s = data.get("kubernetes") or {}
    overlap = set(k8s.get("namespaces", [])) & set(k8s.get("forbidden_namespaces", []))
    if overlap:
        problems.append(f"namespaces both allowed and forbidden: {sorted(overlap)}")
    aws = data.get("aws") or {}
    if "account_id" in aws:
        problems.append("aws.account_id must not be committed (use account_id_env)")
    return problems


def check_allowlist() -> Result:
    need_module("yaml")
    import yaml

    data = yaml.safe_load((ROOT / "tests/attack-scenarios/allowlist.yml").read_text(encoding="utf-8"))
    problems = allowlist_violations(data)
    if problems:
        return Result("FAIL", "; ".join(problems))
    return Result("PASS", f"{len(data['hosts'])} hosts, all inside {data['lab_cidr']}")


# --------------------------------------------------------------------------- #
# Tool checks
# --------------------------------------------------------------------------- #


def _tool(name: str) -> str:
    path = shutil.which(name)
    if not path:
        raise MissingTool(f"'{name}' not installed")
    return path


def _tool_result(out: subprocess.CompletedProcess, ok: str) -> Result:
    if out.returncode == 0:
        return Result("PASS", ok)
    lines = (out.stdout + out.stderr).strip().splitlines()
    return Result("FAIL", " | ".join(lines[:6]))


def check_yamllint() -> Result:
    need_module("yamllint")
    out = run([sys.executable, "-m", "yamllint", "-c", ".yamllint.yml", "--no-warnings", "."])
    return _tool_result(out, "no YAML errors")


def check_sigma() -> Result:
    rules = list((ROOT / "detections/rules/sigma").glob("*.yml")) if (ROOT / "detections/rules/sigma").exists() else []
    if not rules:
        return Result("PASS", "no Sigma rules yet")
    _tool("sigma")
    return _tool_result(run(["sigma", "check", "detections/rules/sigma"]), f"{len(rules)} Sigma rules valid")


def check_terraform() -> Result:
    # Root modules live in infra/terraform/envs/*; shared modules are validated through them.
    envs = ROOT / "infra/terraform/envs"
    roots = sorted({p.parent for p in envs.glob("*/*.tf")}) if envs.exists() else []
    if not roots and list((ROOT / "infra/terraform").rglob("*.tf")):
        return Result("FAIL", "Terraform code found outside infra/terraform/envs/* root modules")
    if not roots:
        return Result("PASS", "no Terraform code yet")
    tf = _tool("terraform")
    out = run([tf, "fmt", "-check", "-recursive", "infra/terraform"])
    if out.returncode != 0:
        return Result("FAIL", "terraform fmt: " + " ".join(out.stdout.split()))
    for r in roots:
        rel = r.relative_to(ROOT).as_posix()
        init = run([tf, f"-chdir={rel}", "init", "-backend=false", "-input=false", "-no-color"])
        if init.returncode != 0:
            return _tool_result(init, "")
        val = run([tf, f"-chdir={rel}", "validate", "-no-color"])
        if val.returncode != 0:
            return _tool_result(val, "")
    return Result("PASS", f"fmt + validate on {len(roots)} root module(s)")


def check_ansible() -> Result:
    files = [p for p in (ROOT / "infra/ansible").rglob("*.yml")]
    if not files:
        return Result("PASS", "no Ansible code yet")
    if sys.platform == "win32":
        raise MissingTool("ansible-lint runs in WSL/Linux only")
    lint = _tool("ansible-lint")
    return _tool_result(run([lint, "infra/ansible"]), f"{len(files)} Ansible files lint-clean")


CHECKS: dict[str, tuple[Callable[[], Result], bool]] = {
    # name: (function, is_fast)
    "hygiene": (check_hygiene, True),
    "secrets": (check_secrets, True),
    "env": (check_env, True),
    "csv": (check_csv, True),
    "diagrams": (check_diagrams, True),
    "matrix": (check_matrix, True),
    "detections": (check_detections, True),
    "allowlist": (check_allowlist, True),
    "yamllint": (check_yamllint, False),
    "sigma": (check_sigma, False),
    "terraform": (check_terraform, False),
    "ansible": (check_ansible, False),
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fast", action="store_true", help="only dependency-light checks")
    parser.add_argument("--strict", action="store_true", help="treat missing tools as failures")
    parser.add_argument("--only", default="", help="comma-separated checks to run")
    parser.add_argument("--skip", default="", help="comma-separated checks to skip")
    args = parser.parse_args(argv)

    only = {c for c in args.only.split(",") if c}
    skip = {c for c in args.skip.split(",") if c}
    unknown = (only | skip) - set(CHECKS)
    if unknown:
        parser.error(f"unknown checks: {', '.join(sorted(unknown))}")

    failed = False
    for name, (func, fast) in CHECKS.items():
        if (only and name not in only) or name in skip or (args.fast and not fast):
            continue
        try:
            result = func()
        except MissingTool as exc:
            result = Result("FAIL" if args.strict else "SKIP", str(exc))
        except Exception as exc:  # noqa: BLE001 - report any crash as a failure
            result = Result("FAIL", f"{type(exc).__name__}: {exc}")
        failed |= result.status == "FAIL"
        print(f"{result.status:4}  {name:11} {result.detail}")
    print("validation FAILED" if failed else "validation passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
