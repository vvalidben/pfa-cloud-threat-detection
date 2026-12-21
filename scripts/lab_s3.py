"""Minimal AWS Signature V4 client for the lab MinIO (S3 API + MinIO admin API), stdlib only.

Used by scripts/test_detections.py to generate real, benign storage and IAM events.
Credentials come from .env through the caller and are never printed or logged; the
request goes straight from the host to the MinIO NodePort (no secret on a command line,
so nothing reaches the Kubernetes audit log or a process list).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import urllib.error
import urllib.parse
import urllib.request

REGION = "us-east-1"  # MinIO default region


def _sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def request(endpoint: str, method: str, path: str, query: dict[str, str] | None = None,
            body: bytes = b"", access_key: str | None = None, secret_key: str | None = None,
            user_agent: str = "pfa-lab-s3", timeout: float = 10) -> tuple[int, bytes]:
    """Send one request; anonymous when no key is given. Returns (HTTP status, body)."""
    query = query or {}
    host = urllib.parse.urlsplit(endpoint).netloc
    # S3 canonical query: keys sorted, values URI-encoded, "key=" for empty sub-resources.
    canonical_query = "&".join(f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
                               for k, v in sorted(query.items()))
    canonical_path = urllib.parse.quote(path, safe="/-_.~")
    headers = {"Host": host, "User-Agent": user_agent}  # the UA is audited: tests put their run marker in it
    if access_key:
        now = dt.datetime.now(dt.timezone.utc)
        amz_date, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
        payload_hash = hashlib.sha256(body).hexdigest()
        headers.update({"x-amz-date": amz_date, "x-amz-content-sha256": payload_hash})
        signed = sorted(k.lower() for k in headers)
        lower = {k.lower(): v for k, v in headers.items()}
        canonical = "\n".join([method, canonical_path, canonical_query,
                               "".join(f"{k}:{lower[k].strip()}\n" for k in signed),
                               ";".join(signed), payload_hash])
        scope = f"{day}/{REGION}/s3/aws4_request"
        to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
        key = _sign(_sign(_sign(_sign(("AWS4" + secret_key).encode(), day), REGION), "s3"), "aws4_request")
        signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
        headers["Authorization"] = (f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
                                    f"SignedHeaders={';'.join(signed)}, Signature={signature}")
    url = endpoint + canonical_path + (f"?{canonical_query}" if canonical_query else "")
    req = urllib.request.Request(url, data=body if method in ("PUT", "POST") else None, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # lab MinIO NodePort, allow-listed host
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()
