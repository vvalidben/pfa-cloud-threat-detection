"""PB-02 Public cloud storage exposure (Sprint 11, docs/playbook-operations.md section 4.2).

Trigger   DET-12 exposure rules (101120 MinIO public bucket policy; 101122-101124 AWS replay).
Enrich    the bucket configuration: current policy, one object name (soar-responder: GetBucketPolicy, ListBucket).
Investigate  which permissions the policy grants to anyone (read / list / write), an anonymous probe that proves or
          disproves the exposure, and who read the bucket anonymously since.
Action    bucket on the allow-list only: remove the public statements (keep any private ones) AFTER approval.
Rollback  put back the exact previous policy (this re-exposes the bucket, so it needs its own one-time token).
"""
from __future__ import annotations

from soar.core import related, summarize

ID, NAME = "PB-02", "Public cloud storage exposure"
READ = {"s3:GetObject", "s3:*", "*"}
LIST = {"s3:ListBucket", "s3:*", "*"}
WRITE = {"s3:PutObject", "s3:DeleteObject", "s3:*", "*"}


def target(alert: dict) -> dict | None:
    d = alert.get("data") or {}
    bucket = (d.get("api") or {}).get("bucket")
    if bucket:
        return {"type": "minio-bucket", "id": bucket}
    name = (((d.get("aws") or {}).get("requestParameters")) or {}).get("bucketName")
    return {"type": "aws-s3-bucket", "id": name} if name else None


def _public(stmt: dict) -> bool:
    p = stmt.get("Principal")
    if p == "*":
        return True
    aws = p.get("AWS") if isinstance(p, dict) else None
    return aws == "*" or (isinstance(aws, list) and "*" in aws)


def analyze(policy: dict | None) -> dict:
    grants = set()
    for st in (policy or {}).get("Statement", []):
        if st.get("Effect") == "Allow" and _public(st):
            acts = set(st["Action"] if isinstance(st.get("Action"), list) else [st.get("Action")])
            grants |= {g for g, s in (("read", READ), ("list", LIST), ("write", WRITE)) if acts & s}
    return {"public_grants": sorted(grants), "public": bool(grants)}


def enrich(ctx) -> dict:
    if ctx.target["type"] != "minio-bucket":
        d = (ctx.alert.get("data") or {}).get("aws") or {}
        return {"bucket": ctx.target["id"], "provider": "aws (replay)", "event": d.get("eventName"), "by": (d.get("userIdentity") or {}).get("arn")}
    b = ctx.target["id"]
    policy = ctx.conn.minio.bucket_policy(b)
    return {"bucket": b, "provider": "minio", "policy": policy, "sample_object": ctx.conn.minio.first_object(b),
            "changed_by": (ctx.alert.get("data") or {}).get("accessKey"), "from": (ctx.alert.get("data") or {}).get("remotehost")}


def investigate(ctx) -> dict:
    out = analyze(ctx.enrichment.get("policy")) if ctx.target["type"] == "minio-bucket" else {"public": True, "public_grants": ["see the AWS event"]}
    if ctx.target["type"] == "minio-bucket":
        probe = ctx.conn.minio.anonymous_probe(ctx.target["id"], ctx.enrichment.get("sample_object"))
        out["anonymous_probe"] = probe
        out["exposure_confirmed"] = any(code == 200 for code in probe.values())
        anon = related(ctx, [{"term": {"data.api.bucket": ctx.target["id"]}}, {"bool": {"must_not": {"exists": {"field": "data.accessKey"}}}}])
        out["anonymous_access"] = {"requests": len(anon), "clients": sorted({(e.get("data") or {}).get("remotehost") for e in anon} - {None}),
                                   "objects": sorted({((e.get("data") or {}).get("api") or {}).get("object") for e in anon} - {None})[:20]}
        out["bucket_events"] = summarize(related(ctx, [{"term": {"data.api.bucket": ctx.target["id"]}}]))
    return out


def title(ctx) -> str:
    return f"Public storage exposure: bucket {ctx.target['id']}"


def description(ctx) -> str:
    inv = ctx.investigation
    return (f"Trigger: {ctx.alert['rule']['description']}. Public grants: {inv.get('public_grants')}; exposure confirmed by an anonymous "
            f"probe: {inv.get('exposure_confirmed')}; anonymous requests seen: {(inv.get('anonymous_access') or {}).get('requests')}.")


def observables(ctx) -> list[dict]:
    out = [{"dataType": "bucket", "data": ctx.target["id"]}]
    if ctx.enrichment.get("changed_by"):
        out.append({"dataType": "user-account", "data": ctx.enrichment["changed_by"]})
    return out + [{"dataType": "ip", "data": ip} for ip in (ctx.investigation.get("anonymous_access") or {}).get("clients", [])]


def proposed_action(ctx) -> dict | None:
    if ctx.target["type"] != "minio-bucket" or not ctx.investigation.get("public"):
        return None
    return {"name": "remove-public-access", "target": ctx.target["id"],
            "impact": "anonymous access to the bucket stops; access with keys is unchanged",
            "rollback": "put back the exact previous policy (this re-exposes the bucket)"}


def recommendations(ctx) -> list[str]:
    if ctx.target["type"] == "aws-s3-bucket":
        return ["AWS track: re-enable Block Public Access and remove the public statements; check S3 server access logs for reads."]
    if not ctx.investigation.get("public"):
        return ["No public statement left in the policy: confirm and close."]
    return ["Sanctioned or platform bucket: never changed automatically; review the policy by hand."]


def execute(ctx, params: dict) -> tuple[dict, dict]:
    b = params["target"]
    before = ctx.conn.minio.bucket_policy(b)
    keep = [s for s in (before or {}).get("Statement", []) if not (s.get("Effect") == "Allow" and _public(s))]
    if keep:
        ctx.conn.minio.put_bucket_policy(b, {**before, "Statement": keep})
    else:
        ctx.conn.minio.delete_bucket_policy(b)
    return {"policy_before": before}, {"bucket": b, "removed_statements": len((before or {}).get("Statement", [])) - len(keep), "kept_statements": len(keep)}


def verify(ctx, params: dict, rollback: bool, state: dict | None = None) -> tuple[bool, str]:
    b = params["target"]
    now_policy = ctx.conn.minio.bucket_policy(b)
    if rollback:
        same = now_policy == (state or {}).get("policy_before")
        return same, "previous policy restored" if same else "policy differs from the saved one"
    sample = ctx.conn.minio.first_object(b)
    probe = ctx.conn.minio.anonymous_probe(b, sample)
    ok = not analyze(now_policy)["public"] and all(code != 200 for code in probe.values())
    return ok, f"anonymous probe {probe}, public grants left {analyze(now_policy)['public_grants']}"


def rollback(ctx, params: dict, state: dict | None) -> dict:
    before = (state or {}).get("policy_before")
    if before:
        ctx.conn.minio.put_bucket_policy(params["target"], before)
    else:
        ctx.conn.minio.delete_bucket_policy(params["target"])
    return {"bucket": params["target"], "restored": "previous policy" if before else "no policy"}
