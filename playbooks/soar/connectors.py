"""Connectors of the PFA SOAR (Sprint 11). Stdlib only; each one uses its own least-privilege identity:

- Indexer   user pfa-soar, role pfa_soar_reader: read wazuh-alerts-* (search) and nothing else
- WazuhAPI  user pfa-soar, role pfa_soar: read agents and inventory, active response on 002/003 only
- MinIO     user soar-responder: bucket-policy read/repair on the lab buckets, user status read/toggle
- Mail      SMTP to Mailpit on the internal Compose network (no credentials)

Every call has a timeout and raises ConnectorError on failure; the engine records it and goes on.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import smtplib
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage


class ConnectorError(Exception):
    pass


def _http(method: str, url: str, headers: dict | None = None, body: bytes | None = None, ctx: ssl.SSLContext | None = None,
          timeout: float = 15) -> tuple[int, dict, bytes]:
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, e.read()
    except (OSError, ValueError) as e:
        raise ConnectorError(f"{method} {urllib.parse.urlsplit(url).netloc}: {type(e).__name__}: {e}") from e


def _tls(cafile: str | None, minimum: ssl.TLSVersion = ssl.TLSVersion.TLSv1_3) -> ssl.SSLContext:
    """Full verification against the deployment CA. TLS 1.3 by default; the indexer gets 1.2 because its HTTP
    layer is pinned to TLSv1.2 (config/siem/indexer/opensearch.yml, plugins.security.ssl.http.enabled_protocols)."""
    ctx = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
    ctx.minimum_version = minimum
    return ctx


class Indexer:
    def __init__(self, url: str, user: str, password: str, cafile: str | None) -> None:
        self.url, self.ctx = url.rstrip("/"), _tls(cafile, ssl.TLSVersion.TLSv1_2)
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()

    def search(self, query: dict, index: str = "wazuh-alerts-*") -> list[dict]:
        st, _, body = _http("POST", f"{self.url}/{index}/_search", {"Authorization": self.auth, "Content-Type": "application/json"},
                            json.dumps(query).encode(), self.ctx)
        if st != 200:
            raise ConnectorError(f"indexer search HTTP {st}: {body[:160]!r}")
        return [h["_source"] for h in json.loads(body)["hits"]["hits"]]

    def get_alert(self, alert_id: str) -> dict | None:
        hits = self.search({"size": 1, "query": {"term": {"id": alert_id}}})
        return hits[0] if hits else None


class WazuhAPI:
    def __init__(self, url: str, user: str, password: str, cafile: str | None) -> None:
        self.url, self.ctx, self.user, self.password = url.rstrip("/"), _tls(cafile), user, password
        self._token, self._exp = None, 0.0

    def _auth(self) -> str:
        if not self._token or time.time() > self._exp:
            basic = base64.b64encode(f"{self.user}:{self.password}".encode()).decode()
            st, _, body = _http("POST", f"{self.url}/security/user/authenticate?raw=true", {"Authorization": f"Basic {basic}"}, b"", self.ctx)
            if st != 200:
                raise ConnectorError(f"Wazuh API authentication HTTP {st}")
            self._token, self._exp = body.decode().strip(), time.time() + 600
        return self._token

    def call(self, method: str, path: str, body: dict | None = None) -> dict:
        payload = json.dumps(body).encode() if body is not None else None
        st, _, raw = _http(method, f"{self.url}{path}", {"Authorization": f"Bearer {self._auth()}", "Content-Type": "application/json"}, payload, self.ctx)
        if st == 401:  # the API revokes a user's tokens when the user is updated: authenticate again once
            self._token = None
            st, _, raw = _http(method, f"{self.url}{path}", {"Authorization": f"Bearer {self._auth()}", "Content-Type": "application/json"}, payload, self.ctx)
        data = json.loads(raw or b"{}")
        if st != 200 or data.get("error"):
            raise ConnectorError(f"Wazuh API {method} {path.split('?')[0]} HTTP {st}: {str(data.get('message') or data)[:160]}")
        return data["data"]

    def agent(self, agent_id: str) -> dict:
        items = self.call("GET", f"/agents?agents_list={agent_id}&select=id,name,ip,status,os.name,os.version,version,group,lastKeepAlive,dateAdd")
        if not items["affected_items"]:
            raise ConnectorError(f"agent {agent_id} not found")
        return items["affected_items"][0]

    def inventory(self, agent_id: str, kind: str, limit: int = 50) -> list[dict]:
        return self.call("GET", f"/syscollector/{agent_id}/{kind}?limit={limit}")["affected_items"]

    def active_response(self, agent_id: str, command: str, args: list[str]) -> dict:
        return self.call("PUT", f"/active-response?agents_list={agent_id}", {"command": command, "arguments": args})


def _sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


class MinIO:
    """S3 SigV4 (same scheme as scripts/lab_s3.py) plus the unencrypted admin calls PB-01 needs."""

    def __init__(self, endpoint: str, access_key: str | None, secret_key: str | None, region: str = "us-east-1") -> None:
        self.endpoint, self.ak, self.sk, self.region = endpoint.rstrip("/"), access_key, secret_key, region

    def request(self, method: str, path: str, query: dict | None = None, body: bytes = b"", anonymous: bool = False) -> tuple[int, bytes]:
        query = query or {}
        host = urllib.parse.urlsplit(self.endpoint).netloc
        cq = "&".join(f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}" for k, v in sorted(query.items()))
        url = f"{self.endpoint}{urllib.parse.quote(path)}" + (f"?{cq}" if cq else "")
        headers = {"User-Agent": "pfa-soar/1.0"}
        if not anonymous:
            now = dt.datetime.now(dt.timezone.utc)
            amz, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
            payload = hashlib.sha256(body).hexdigest()
            headers.update({"host": host, "x-amz-date": amz, "x-amz-content-sha256": payload})
            signed = "host;x-amz-content-sha256;x-amz-date"
            creq = "\n".join([method, urllib.parse.quote(path), cq, f"host:{host}\nx-amz-content-sha256:{payload}\nx-amz-date:{amz}\n", signed, payload])
            scope = f"{day}/{self.region}/s3/aws4_request"
            sts = "\n".join(["AWS4-HMAC-SHA256", amz, scope, hashlib.sha256(creq.encode()).hexdigest()])
            k = _sign(_sign(_sign(_sign(f"AWS4{self.sk}".encode(), day), self.region), "s3"), "aws4_request")
            headers["Authorization"] = (f"AWS4-HMAC-SHA256 Credential={self.ak}/{scope}, SignedHeaders={signed}, "
                                        f"Signature={hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()}")
        st, _, raw = _http(method, url, headers, body or None)
        return st, raw

    def bucket_policy(self, bucket: str) -> dict | None:
        st, raw = self.request("GET", f"/{bucket}/", {"policy": ""})
        if st == 404:
            return None
        if st != 200:
            raise ConnectorError(f"GetBucketPolicy {bucket}: HTTP {st}")
        return json.loads(raw)

    def put_bucket_policy(self, bucket: str, policy: dict) -> None:
        st, raw = self.request("PUT", f"/{bucket}/", {"policy": ""}, json.dumps(policy).encode())
        if st not in (200, 204):
            raise ConnectorError(f"PutBucketPolicy {bucket}: HTTP {st} {raw[:120]!r}")

    def delete_bucket_policy(self, bucket: str) -> None:
        st, raw = self.request("DELETE", f"/{bucket}/", {"policy": ""})
        if st not in (200, 204):
            raise ConnectorError(f"DeleteBucketPolicy {bucket}: HTTP {st} {raw[:120]!r}")

    def first_object(self, bucket: str) -> str | None:
        st, raw = self.request("GET", f"/{bucket}/", {"list-type": "2", "max-keys": "1"})
        if st != 200:
            raise ConnectorError(f"ListObjectsV2 {bucket}: HTTP {st}")
        text = raw.decode("utf-8", "replace")
        start = text.find("<Key>")
        return text[start + 5:text.find("</Key>", start)] if start >= 0 else None

    def anonymous_probe(self, bucket: str, key: str | None) -> dict:
        out = {"list": self.request("GET", f"/{bucket}/", {"list-type": "2", "max-keys": "1"}, anonymous=True)[0]}
        if key:
            out["read"] = self.request("HEAD", f"/{bucket}/{key}", anonymous=True)[0]
        return out

    def user_info(self, access_key: str) -> dict:
        st, raw = self.request("GET", "/minio/admin/v3/user-info", {"accessKey": access_key})
        if st != 200:
            raise ConnectorError(f"admin user-info {access_key}: HTTP {st}")
        return json.loads(raw)

    def set_user_status(self, access_key: str, status: str) -> None:
        st, raw = self.request("PUT", "/minio/admin/v3/set-user-status", {"accessKey": access_key, "status": status})
        if st != 200:
            raise ConnectorError(f"admin set-user-status {access_key}={status}: HTTP {st} {raw[:120]!r}")


class Mail:
    def __init__(self, host: str, port: int, sender: str, to: list[str]) -> None:
        self.host, self.port, self.sender, self.to = host, port, sender, to

    def send(self, subject: str, text: str) -> None:
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = self.sender, ", ".join(self.to), subject
        msg.set_content(text)
        try:
            with smtplib.SMTP(self.host, self.port, timeout=10) as s:
                s.send_message(msg)
        except (OSError, smtplib.SMTPException) as e:
            raise ConnectorError(f"SMTP {self.host}:{self.port}: {e}") from e
