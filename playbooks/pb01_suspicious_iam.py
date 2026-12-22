"""PB-01 Suspicious IAM activity (Sprint 11, docs/playbook-operations.md section 4.1).

Trigger   DET-15 alerting rules (101150-101155): IAM change or refused IAM call (AWS replay, MinIO, Kubernetes tokens).
Enrich    the identity: MinIO user status, policies and groups (soar-responder, admin:GetUser); Kubernetes and AWS
          identities from the alert itself (the SOAR has no right to read RBAC or AWS).
Investigate  every alert of the same identity in the context window: rules, refusals, source IPs, other detections.
Action    MinIO identity on the allow-list only: disable the user (admin:DisableUser) AFTER approval.
Rollback  enable the user again (its previous status is kept as evidence).
"""
from __future__ import annotations

from soar.core import related, summarize

ID, NAME = "PB-01", "Suspicious IAM activity"


def target(alert: dict) -> dict | None:
    d = alert.get("data") or {}
    if "minio-audit" in (alert.get("location") or "") or "accessKey" in d:
        return {"type": "minio-user", "id": d["accessKey"]} if d.get("accessKey") else None
    user = (d.get("user") or {}).get("username")
    if user:
        return {"type": "k8s-serviceaccount" if user.startswith("system:serviceaccount:") else "k8s-user", "id": user}
    arn = ((d.get("aws") or {}).get("userIdentity") or {}).get("arn")
    return {"type": "aws-iam", "id": arn} if arn else None


def _filter(t: dict) -> list[dict]:
    field = {"minio-user": "data.accessKey", "k8s-serviceaccount": "data.user.username", "k8s-user": "data.user.username",
             "aws-iam": "data.aws.userIdentity.arn"}[t["type"]]
    return [{"term": {field: t["id"]}}]


def enrich(ctx) -> dict:
    d, t = ctx.alert.get("data") or {}, ctx.target
    out = {"identity_type": t["type"], "identity": t["id"], "trigger": ctx.alert["rule"]["description"]}
    if t["type"] == "minio-user":
        info = ctx.conn.minio.user_info(t["id"])
        out.update({"status": info.get("status"), "policies": info.get("policyName"), "groups": info.get("memberOf"),
                    "updated": info.get("updatedAt")})
        out.update({"source_ip": d.get("remotehost"), "user_agent": d.get("userAgent"), "api": (d.get("api") or {}).get("name"),
                    "http_status": (d.get("api") or {}).get("statusCode")})
    elif t["type"].startswith("k8s"):
        u = d.get("user") or {}
        out.update({"groups": u.get("groups"), "source_ips": d.get("sourceIPs"), "user_agent": d.get("userAgent"),
                    "verb": d.get("verb"), "resource": (d.get("objectRef") or {}), "response": (d.get("responseStatus") or {}).get("code")})
    else:
        ui = (d.get("aws") or {}).get("userIdentity") or {}
        out.update({"account": ui.get("accountId"), "principal_type": ui.get("type"), "source_ip": (d.get("aws") or {}).get("sourceIPAddress"),
                    "event": (d.get("aws") or {}).get("eventName"), "error": (d.get("aws") or {}).get("errorCode")})
    return out


def investigate(ctx) -> dict:
    events = related(ctx, _filter(ctx.target))
    s = summarize(events)
    ips, refused = set(), 0
    for e in events:
        d = e.get("data") or {}
        ips.update(filter(None, [d.get("remotehost"), (d.get("aws") or {}).get("sourceIPAddress")] + list(d.get("sourceIPs") or [])))
        code = (d.get("api") or {}).get("statusCode") or (d.get("responseStatus") or {}).get("code")
        refused += bool((code and str(code)[0] in "45") or (d.get("aws") or {}).get("errorCode"))
    s.update({"source_ips": sorted(ips), "refused_calls": refused,
              "assessment": ("repeated refused privileged calls: probing beyond its rights" if refused >= 3
                             else "privileged IAM call: confirm it was planned")})
    return s


def title(ctx) -> str:
    return f"Suspicious IAM activity by {ctx.target['type']} {ctx.target['id']}"


def description(ctx) -> str:
    inv = ctx.investigation
    return (f"Trigger: {ctx.alert['rule']['description']}. {inv.get('events', '?')} related events in the context window, "
            f"{inv.get('refused_calls', '?')} refused; detections: {[d['rule'] for d in inv.get('detections', [])]}.")


def observables(ctx) -> list[dict]:
    return [{"dataType": "user-account", "data": ctx.target["id"]}] + [{"dataType": "ip", "data": ip} for ip in ctx.investigation.get("source_ips", [])]


def proposed_action(ctx) -> dict | None:
    if ctx.target["type"] != "minio-user":
        return None
    return {"name": "disable-minio-user", "target": ctx.target["id"],
            "impact": "the access key stops working at once for every application that uses it",
            "rollback": "enable the user again (its previous status is restored)"}


def recommendations(ctx) -> list[str]:
    t = ctx.target["type"]
    if t.startswith("k8s"):
        return ["Review the ServiceAccount's RoleBindings; rotate its token (delete the token Secret or recreate the ServiceAccount).",
                "Contain the workloads that use it with a deny-all NetworkPolicy (soar-responder may do this in shop/ci)."]
    if t == "aws-iam":
        return ["AWS track: deactivate the access key (UpdateAccessKey Inactive) and review the IAM change in CloudTrail."]
    return ["Platform or administrator key: never disabled automatically; rotate it by hand if it is compromised."]


def execute(ctx, params: dict) -> tuple[dict, dict]:
    before = ctx.conn.minio.user_info(params["target"]).get("status")
    ctx.conn.minio.set_user_status(params["target"], "disabled")
    return {"status_before": before}, {"user": params["target"], "status": "disabled", "previous": before}


def verify(ctx, params: dict, rollback: bool, state: dict | None = None) -> tuple[bool, str]:
    status = ctx.conn.minio.user_info(params["target"]).get("status")
    want = ((state or {}).get("status_before") or "enabled") if rollback else "disabled"
    return status == want, f"user status is {status} (expected {want})"


def rollback(ctx, params: dict, state: dict | None) -> dict:
    status = (state or {}).get("status_before") or "enabled"
    ctx.conn.minio.set_user_status(params["target"], status)
    return {"user": params["target"], "status": status}
