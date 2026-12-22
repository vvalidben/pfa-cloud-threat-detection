"""Offline tests of the PFA SOAR and its three playbooks with SYNTHETIC alerts (Sprint 11).

The alerts are derived from real lab alerts (fixtures/alerts.json); every connector is a fake that records what
would have been done. Asserts the brief's rules: no high-impact action without explicit approval, allow-lists,
kill switch, rate limit, re-verification, error handling, audit chain, rollback.
"""
from __future__ import annotations

import copy
import importlib
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "playbooks"))
from soar import core  # noqa: E402
from soar.connectors import ConnectorError  # noqa: E402

CFG = json.loads((ROOT / "config/case-management/soar.json").read_text(encoding="utf-8"))
FIX = json.loads((ROOT / "tests/playbooks/fixtures/alerts.json").read_text(encoding="utf-8"))["alerts"]
NOW_MS = lambda: time.strftime("%Y-%m-%dT%H:%M:%S.000+0000", time.gmtime())  # noqa: E731


# ------------------------------------------------------------------ fakes
def _get(doc, path):
    for p in path.split("."):
        if not isinstance(doc, dict) or p not in doc:
            return None
        doc = doc[p]
    return doc


def _match(doc: dict, f: dict) -> bool:
    if "term" in f:
        (k, v), = f["term"].items()
        val = _get(doc, k)
        return v in val if isinstance(val, list) else val == v
    if "terms" in f:
        (k, v), = f["terms"].items()
        return _get(doc, k) in v
    if "range" in f:
        (k, r), = f["range"].items()
        ts = core.alert_epoch(doc) * 1000
        return all({"gt": ts > r.get("gt", -1e18), "gte": ts >= r.get("gte", -1e18), "lte": ts <= r.get("lte", 1e18)}.values())
    if "bool" in f:
        b = f["bool"]
        return all(_match(doc, x) for x in b.get("filter", [])) and not any(_match(doc, x) for x in _as_list(b.get("must_not")))
    if "exists" in f:
        return _get(doc, f["exists"]["field"]) is not None
    raise AssertionError(f"unsupported filter {f}")


def _as_list(x):
    return [] if x is None else x if isinstance(x, list) else [x]


class FakeIndexer:
    def __init__(self, docs):
        self.docs, self.fail = list(docs), False

    def search(self, query):
        if self.fail:
            raise ConnectorError("indexer down")
        flt = query["query"]["bool"]["filter"]
        return [d for d in self.docs if all(_match(d, f) for f in flt)][: query.get("size", 10)]

    def get_alert(self, alert_id):
        return next((d for d in self.docs if d.get("id") == alert_id), None)


class FakeMinio:
    def __init__(self):
        self.users = {"shop-api": "enabled", "pfa-dettest-ir-user": "enabled", "minio-admin": "enabled"}
        self.policies, self.calls, self.fail = {}, [], False

    def _f(self):
        if self.fail:
            raise ConnectorError("minio down")

    def user_info(self, ak):
        self._f()
        return {"status": self.users[ak], "policyName": "readonly"}

    def set_user_status(self, ak, status):
        self._f()
        self.calls.append(("set_user_status", ak, status))
        self.users[ak] = status

    def bucket_policy(self, b):
        self._f()
        return copy.deepcopy(self.policies.get(b))

    def put_bucket_policy(self, b, p):
        self.calls.append(("put_bucket_policy", b))
        self.policies[b] = copy.deepcopy(p)

    def delete_bucket_policy(self, b):
        self.calls.append(("delete_bucket_policy", b))
        self.policies.pop(b, None)

    def first_object(self, b):
        return "exposure-test.txt"

    def anonymous_probe(self, b, key):
        import pb02_storage_exposure as pb02
        g = pb02.analyze(self.policies.get(b))["public_grants"]
        return {"list": 200 if "list" in g else 403, "read": 200 if "read" in g else 403}


class FakeWazuh:
    def __init__(self):
        self.calls, self.status = [], {"002": "active", "001": "active"}

    def agent(self, aid):
        return {"id": aid, "name": {"002": "vm-web", "001": "vm-k3s"}.get(aid), "ip": "10.10.10.20", "status": self.status.get(aid, "active"),
                "os": {"name": "Ubuntu"}, "lastKeepAlive": "now"}

    def inventory(self, aid, kind, limit=50):
        return []

    def active_response(self, aid, command, args):
        self.calls.append((aid, command, args))
        return {"affected_items": [aid], "failed_items": []}


class FakeMail:
    def __init__(self):
        self.sent, self.fail = [], False

    def send(self, subject, text):
        if self.fail:
            raise ConnectorError("smtp down")
        self.sent.append((subject, text))


@pytest.fixture
def soar(tmp_path, monkeypatch):
    monkeypatch.setattr(importlib.import_module("pb03_compromised_vm").time, "sleep", lambda s: None)
    conn = SimpleNamespace(indexer=FakeIndexer([]), minio=FakeMinio(), wazuh=FakeWazuh())
    mail = FakeMail()
    pbs = {pid: importlib.import_module(p["module"]) for pid, p in CFG["playbooks"].items()}
    eng = core.Engine(CFG, core.Store(str(tmp_path / "soar.db")), core.Audit(tmp_path / "audit.jsonl"), conn, pbs, mail)
    return SimpleNamespace(engine=eng, conn=conn, mail=mail, audit=tmp_path / "audit.jsonl")


def alert(key: str, n: int = 1, **over) -> dict:
    a = copy.deepcopy(FIX[key])
    a["id"], a["timestamp"] = f"1800000000.{n}{key[-3:]}", NOW_MS()
    for path, value in over.items():
        node = a
        *head, last = path.split("__")
        for p in head:
            node = node.setdefault(p, {})
        node[last] = value
    return a


def ingest(s, a: dict) -> str | None:
    s.conn.indexer.docs.append(a)
    return s.engine.handle_alert(a)


def token_from_mail(s) -> tuple[str, str]:
    m = re.search(r"approve (A-[0-9a-f]{8}) --token (\S+)", s.mail.sent[-1][1])
    return m.group(1), m.group(2)


def events(s) -> list[str]:
    return [json.loads(line)["event"] for line in s.audit.read_text(encoding="utf-8").splitlines()]


# ------------------------------------------------------------------ the three playbooks, happy path
def pb01(s):
    s.conn.minio.users["pfa-dettest-ir-user"] = "enabled"
    return ingest(s, alert("pb01_minio", data__accessKey="pfa-dettest-ir-user"))


def pb02(s):
    b = "pfa-dettest-ir-bucket"
    s.conn.minio.policies[b] = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": ["*"]}, "Action": ["s3:GetObject"], "Resource": [f"arn:aws:s3:::{b}/*"]},
        {"Effect": "Allow", "Principal": {"AWS": ["arn:aws:iam:::user/shop-api"]}, "Action": ["s3:PutObject"], "Resource": [f"arn:aws:s3:::{b}/*"]}]}
    return ingest(s, alert("pb02_minio", data__api__bucket=b))


def pb03(s):
    return ingest(s, alert("pb03_vm_web"))


def changed(s, pid):
    return {"PB-01": lambda: s.conn.minio.users["pfa-dettest-ir-user"] == "disabled",
            "PB-02": lambda: any(c[0] in ("put_bucket_policy", "delete_bucket_policy") for c in s.conn.minio.calls),
            "PB-03": lambda: any(c[2][0] == "isolate" for c in s.conn.wazuh.calls)}[pid]()


@pytest.mark.parametrize("pid,run", [("PB-01", pb01), ("PB-02", pb02), ("PB-03", pb03)])
def test_alert_becomes_case_notification_and_pending_approval_but_no_action(soar, pid, run):
    cid = run(soar)
    case = soar.engine.store.case(cid)
    assert case["playbook"] == pid and case["status"] == "awaiting-approval"
    assert case["data"]["enrichment"] and "error" not in case["data"]["enrichment"]
    assert case["data"]["investigation"] and "error" not in case["data"]["investigation"]
    assert case["actions"][0]["status"] == "pending"
    subject, text = soar.mail.sent[-1]
    assert "(approval required)" in subject and "Nothing happens without approval" in text
    assert not changed(soar, pid), "a high-impact action ran without approval"
    assert ["alert_received", "enrichment_done", "investigation_done", "case_created", "approval_requested", "notification_sent"] == events(soar)


@pytest.mark.parametrize("pid,run", [("PB-01", pb01), ("PB-02", pb02), ("PB-03", pb03)])
def test_approved_action_executes_verifies_and_rolls_back(soar, pid, run):
    cid = run(soar)
    aid, tok = token_from_mail(soar)
    soar.engine.set_actions_enabled(True, "lead")
    out = soar.engine.approve(aid, tok, "alice", "confirmed malicious")
    assert out["status"] == "executed" and out["verified"], out
    assert changed(soar, pid)
    assert soar.engine.store.case(cid)["status"] == "contained"
    rb = re.search(r"rollback (A-[0-9a-f]{8}) --token (\S+)", soar.mail.sent[-1][1]).group(2)
    with pytest.raises(PermissionError):
        soar.engine.rollback(aid, tok, "alice", "the approval token is not a rollback token")
    back = soar.engine.rollback(aid, rb, "alice", "false positive after review")
    assert back["status"] == "rolled_back" and back["verified"], back
    with pytest.raises(PermissionError):
        soar.engine.rollback(aid, rb, "alice", "a rollback token works once")


def test_pb01_rollback_restores_the_previous_status(soar):
    pb01(soar)
    aid, tok = token_from_mail(soar)
    soar.engine.set_actions_enabled(True, "lead")
    soar.engine.approve(aid, tok, "alice", "ok")
    rb = re.search(r"--token (\S+) --analyst <name> --reason", soar.mail.sent[-1][1]).group(1)
    soar.engine.rollback(aid, rb, "alice", "undo")
    assert soar.conn.minio.users["pfa-dettest-ir-user"] == "enabled"


def test_pb02_keeps_private_statements_and_restores_the_exact_policy(soar):
    pb02(soar)
    before = copy.deepcopy(soar.conn.minio.policies["pfa-dettest-ir-bucket"])
    aid, tok = token_from_mail(soar)
    soar.engine.set_actions_enabled(True, "lead")
    soar.engine.approve(aid, tok, "alice", "exposure confirmed")
    after = soar.conn.minio.policies["pfa-dettest-ir-bucket"]
    assert len(after["Statement"]) == 1 and after["Statement"][0]["Principal"]["AWS"] != ["*"]
    rb = re.search(r"--token (\S+) --analyst <name> --reason", soar.mail.sent[-1][1]).group(1)
    soar.engine.rollback(aid, rb, "alice", "owner confirms it must be public")
    assert soar.conn.minio.policies["pfa-dettest-ir-bucket"] == before


def test_pb03_isolation_carries_case_and_ttl(soar):
    cid = pb03(soar)
    aid, tok = token_from_mail(soar)
    soar.engine.set_actions_enabled(True, "lead")
    soar.engine.approve(aid, tok, "alice", "ok")
    agent, command, args = soar.conn.wazuh.calls[-1]
    assert (agent, command, args) == ("002", "!pfa-isolate", ["isolate", cid, str(CFG["isolation"]["ttl_seconds"])])


# ------------------------------------------------------------------ approval gate
def test_wrong_token_missing_analyst_or_reason_are_refused_and_audited(soar):
    pb01(soar)
    aid, tok = token_from_mail(soar)
    soar.engine.set_actions_enabled(True, "lead")
    for args in ((aid, "wrong", "alice", "r"), (aid, tok, "", "r"), (aid, tok, "alice", " "), ("A-00000000", tok, "alice", "r")):
        with pytest.raises(PermissionError):
            soar.engine.approve(*args)
    assert "approval_invalid_token" in events(soar)
    assert soar.conn.minio.users["pfa-dettest-ir-user"] == "enabled"
    assert soar.engine.store.action(aid)["status"] == "pending"


def test_expired_approval_cannot_be_used(soar):
    pb01(soar)
    aid, tok = token_from_mail(soar)
    soar.engine.store.update_action(aid, expires=time.time() - 1)
    soar.engine.set_actions_enabled(True, "lead")
    with pytest.raises(PermissionError, match="expired"):
        soar.engine.approve(aid, tok, "alice", "too late")
    assert soar.conn.minio.users["pfa-dettest-ir-user"] == "enabled"


def test_rejection_closes_the_request(soar):
    pb01(soar)
    aid, tok = token_from_mail(soar)
    assert soar.engine.reject(aid, tok, "alice", "planned change")["status"] == "rejected"
    with pytest.raises(PermissionError):
        soar.engine.approve(aid, tok, "alice", "changed my mind")


def test_kill_switch_turns_an_approved_action_into_a_dry_run(soar):
    pb01(soar)
    aid, tok = token_from_mail(soar)
    assert soar.engine.store.get_state("actions_enabled") == "0"  # the default
    out = soar.engine.approve(aid, tok, "alice", "ok")
    assert out["status"] == "dry_run" and soar.conn.minio.users["pfa-dettest-ir-user"] == "enabled"


def test_rate_limit_one_action_per_target_per_window(soar):
    pb01(soar)
    aid, tok = token_from_mail(soar)
    soar.engine.set_actions_enabled(True, "lead")
    soar.engine.approve(aid, tok, "alice", "ok")
    soar.engine.store.q("UPDATE cases SET status='closed'")
    ingest(soar, alert("pb01_minio", n=2, data__accessKey="pfa-dettest-ir-user"))
    aid2, tok2 = token_from_mail(soar)
    assert soar.engine.approve(aid2, tok2, "alice", "again")["status"] == "refused"


def test_forged_or_deleted_alert_is_never_acted_on(soar):
    cid = pb01(soar)
    aid, tok = token_from_mail(soar)
    soar.conn.indexer.docs.clear()  # the alert is not in the SIEM any more
    soar.engine.set_actions_enabled(True, "lead")
    out = soar.engine.approve(aid, tok, "alice", "ok")
    assert out["status"] == "refused" and "not in the SIEM" in out["why"]
    assert soar.conn.minio.users["pfa-dettest-ir-user"] == "enabled" and soar.engine.store.case(cid)


# ------------------------------------------------------------------ allow-lists
@pytest.mark.parametrize("key,over,why", [
    ("pb01_minio", {"data__accessKey": "minio-admin"}, "never-act"),
    ("pb01_minio", {"data__accessKey": "someone-else"}, "not on the containment allow-list"),
    ("pb01_k8s", {}, "recommendation only"),
    ("pb01_aws", {}, "recommendation only"),
    ("pb02_minio", {"data__api__bucket": "shop-public-assets"}, "never-act"),
    ("pb03_vm_k3s", {"agent__id": "001", "agent__name": "vm-k3s"}, "not containable"),
])
def test_targets_outside_the_allow_list_get_a_case_but_no_action(soar, key, over, why):
    cid = ingest(soar, alert(key, **over))
    case = soar.engine.store.case(cid)
    assert case and not case["actions"] and case["status"] == "investigating"
    assert why in case["data"]["target"]["why"]
    assert "No automated action" in soar.mail.sent[-1][1] and "Recommendation" in soar.mail.sent[-1][1]


# ------------------------------------------------------------------ correlation and errors
def test_repeated_alerts_for_one_target_join_one_case_with_one_notification(soar):
    cid = pb01(soar)
    n = len(soar.mail.sent)
    assert ingest(soar, alert("pb01_minio", n=2, data__accessKey="pfa-dettest-ir-user")) == cid
    assert len(soar.mail.sent) == n and len(soar.engine.store.case(cid)["alerts"]) == 2
    assert ingest(soar, alert("pb01_minio", n=2, data__accessKey="pfa-dettest-ir-user")) is None  # duplicate id


def test_connector_failure_degrades_a_step_but_still_creates_the_case(soar):
    soar.conn.minio.fail = True
    cid = pb01(soar)
    case = soar.engine.store.case(cid)
    assert "error" in case["data"]["enrichment"] and "enrichment_failed" in events(soar)


def test_mail_failure_keeps_the_case_and_records_it(soar):
    soar.mail.fail = True
    cid = pb01(soar)
    assert soar.engine.store.case(cid) and "notification_failed" in events(soar)


def test_failed_notification_is_retried_and_no_usable_token_exists_before_delivery(soar, tmp_path):
    soar.mail.fail = True
    cid = pb01(soar)
    aid = soar.engine.store.case(cid)["actions"][0]["id"]
    soar.engine.set_actions_enabled(True, "lead")
    with pytest.raises(PermissionError):  # nobody can hold a token: none was delivered
        soar.engine.approve(aid, "guess", "alice", "no token yet")
    template = soar.engine.store.q("SELECT template FROM outbox")[0][0]
    assert "{{approval:" in template and "--token {{approval:" in template
    soar.engine.store.q("UPDATE outbox SET next_try=0")
    assert soar.engine.retry_outbox() == 0  # still down: retried, kept, backed off
    assert soar.engine.store.q("SELECT attempts, next_try > ? FROM outbox", (time.time(),))[0] == (2, 1)
    soar.mail.fail = False
    soar.engine.store.q("UPDATE outbox SET next_try=0")
    assert soar.engine.retry_outbox() == 1 and not soar.engine.store.q("SELECT 1 FROM outbox")
    aid2, tok = token_from_mail(soar)
    assert aid2 == aid and "{{" not in soar.mail.sent[-1][1]
    assert soar.engine.approve(aid, tok, "alice", "delivered late")["status"] == "executed"
    assert "notification_retry_failed" in events(soar)


def test_an_approval_left_unseen_past_its_expiry_is_reissued_when_delivered(soar):
    soar.mail.fail = True
    cid = pb01(soar)
    aid = soar.engine.store.case(cid)["actions"][0]["id"]
    soar.engine.store.update_action(aid, expires=time.time() - 1)
    soar.engine.expire_approvals()
    assert soar.engine.store.action(aid)["status"] == "expired"
    soar.mail.fail = False
    soar.engine.store.q("UPDATE outbox SET next_try=0")
    soar.engine.retry_outbox()
    a = soar.engine.store.action(aid)
    assert a["status"] == "pending" and a["expires"] > time.time() + 3000


def test_action_failure_marks_the_case_for_attention(soar):
    pb01(soar)
    aid, tok = token_from_mail(soar)
    soar.engine.set_actions_enabled(True, "lead")
    soar.conn.minio.fail = True
    assert soar.engine.approve(aid, tok, "alice", "ok")["status"] == "failed"
    assert soar.engine.store.case(soar.engine.store.action(aid)["case_id"])["status"] == "needs-attention"


def test_poll_routes_new_alerts_and_survives_a_bad_one(soar):
    good = alert("pb03_vm_web", n=3)
    bad = alert("pb01_minio", n=4)
    bad["data"] = None  # malformed
    soar.conn.indexer.docs += [bad, good]
    soar.engine.store.set_state("checkpoint", str(time.time() - 60))
    assert soar.engine.poll_once() == 1


def test_closing_a_case_withdraws_pending_approvals_and_reopens_on_new_alerts(soar):
    cid = pb01(soar)
    aid, tok = token_from_mail(soar)
    with pytest.raises(PermissionError):
        soar.engine.close(cid, "alice", "")
    assert soar.engine.close(cid, "alice", "planned test")["status"] == "closed"
    assert soar.engine.store.action(aid)["status"] == "withdrawn"
    with pytest.raises(PermissionError):
        soar.engine.approve(aid, tok, "alice", "too late")
    assert ingest(soar, alert("pb01_minio", n=5, data__accessKey="pfa-dettest-ir-user")) != cid


# ------------------------------------------------------------------ audit
def test_audit_log_is_hash_chained_and_tamper_evident(soar):
    pb01(soar)
    ok, detail = core.Audit.verify(soar.audit)
    assert ok, detail
    lines = soar.audit.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[1])
    rec["actor"] = "someone-else"
    lines[1] = json.dumps(rec, sort_keys=True)
    soar.audit.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert core.Audit.verify(soar.audit)[0] is False


def test_no_token_is_stored_or_logged_in_clear(soar, tmp_path):
    pb01(soar)
    aid, tok = token_from_mail(soar)
    assert tok not in soar.audit.read_text(encoding="utf-8")
    assert tok not in (tmp_path / "soar.db").read_bytes().decode("latin-1")


# ------------------------------------------------------------------ least privilege and configuration
def test_trigger_rules_are_alerting_rules_of_the_intended_detections():
    texts = {f.stem: f.read_text(encoding="utf-8") for f in (ROOT / "detections/rules/wazuh").glob("DET-*.xml")}
    owner = {rid: d for d, t in texts.items() for rid in re.findall(r'<rule id="(\d+)"', t)}
    expect = {"PB-01": {"DET-15"}, "PB-02": {"DET-12"}, "PB-03": {"DET-23", "DET-03", "DET-21"}}
    for pid, p in CFG["playbooks"].items():
        assert {owner[r] for r in p["rules"]} <= expect[pid], pid
    assert "101210" not in CFG["playbooks"]["PB-03"]["rules"]  # an agent that is down cannot be isolated


def test_responder_identities_are_least_privilege():
    pol = json.loads((ROOT / "config/case-management/minio-policy-soar-responder.json").read_text(encoding="utf-8"))
    acts = {a for s in pol["Statement"] if s["Effect"] == "Allow" for a in s["Action"]}
    assert acts == {"s3:GetBucketPolicy", "s3:PutBucketPolicy", "s3:DeleteBucketPolicy", "s3:ListBucket",
                    "admin:GetUser", "admin:EnableUser", "admin:DisableUser"}
    assert not any("*" in a for a in acts) and not any(s.get("Resource") == ["arn:aws:s3:::*"] for s in pol["Statement"])
    assert any(s["Effect"] == "Deny" and "arn:aws:s3:::shop-public-assets" in s["Resource"] for s in pol["Statement"])
    rbac = json.loads((ROOT / "config/case-management/wazuh-api-rbac-pfa-soar.json").read_text(encoding="utf-8"))["policies"]
    assert rbac["pfa_soar_active_response"]["resources"] == ["agent:id:002", "agent:id:003"]
    assert {a for p in rbac.values() for a in p["actions"]} == {"agent:read", "syscollector:read", "active-response:command"}
    role = json.loads((ROOT / "config/case-management/indexer-role-pfa-soar-reader.json").read_text(encoding="utf-8"))
    assert role["cluster_permissions"] == [] and role["index_permissions"] == [{"index_patterns": ["wazuh-alerts-*"], "allowed_actions": ["read"]}]
    assert CFG["actions_enabled_default"] is False
    assert {"minio-admin", "soar-responder"} <= set(CFG["allow_list"]["minio_identities"]["never"])
    assert set(CFG["allow_list"]["agents"]["allow"]) == {"002", "003"}


def test_isolation_script_keeps_management_access_and_auto_releases():
    sh = (ROOT / "playbooks/actions/pfa-isolate.sh").read_text(encoding="utf-8")
    assert "--dport 22" in sh and "--dports 1514,1515" in sh and "MGMT=10.10.10.1" in sh
    assert "systemd-run" in sh and "--on-active" in sh and "release" in sh
    assert "^PFA-[0-9]{8}-[0-9]{4}$" in sh and "-le 86400" in sh  # arguments validated
    assert "ESTABLISHED" not in sh  # existing attacker connections are cut too
    assert "read -r" in sh and "head -c" not in sh  # execd keeps stdin open: read one line, never wait for EOF
    bash = shutil.which("bash")
    if bash and sys.platform != "win32":
        assert subprocess.run([bash, "-n", str(ROOT / "playbooks/actions/pfa-isolate.sh")]).returncode == 0
