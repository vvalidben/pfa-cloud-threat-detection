"""shop-api (C-13): minimal order API of the fictional lab shop (architecture §3.2).

Standard library only (the lab has no Internet in run mode, so nothing is pip-installed).
- GET  /health        liveness
- GET  /api/products  static catalogue
- POST /api/orders    stores the invoice as JSON in MinIO bucket shop-invoices with the
                      shop-api access key (least privilege: PutObject/GetObject on that
                      bucket only), signed with AWS Signature V4.
One JSON log line per request on stdout (LS-09) -> container log -> Fluent Bit.
"""
import datetime as dt
import hashlib
import hmac
import json
import os
import time
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

S3_ENDPOINT = os.environ["S3_ENDPOINT"]          # http://minio.storage.svc.cluster.local:9000
S3_ACCESS_KEY = os.environ["S3_ACCESS_KEY"]
S3_SECRET_KEY = os.environ["S3_SECRET_KEY"]
BUCKET = os.environ.get("S3_BUCKET", "shop-invoices")
REGION = "us-east-1"
PRODUCTS = [{"sku": "TEA-01", "name": "Green tea", "price_cents": 450},
            {"sku": "MUG-02", "name": "Ceramic mug", "price_cents": 1200},
            {"sku": "BAG-03", "name": "Canvas bag", "price_cents": 900}]


def _sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def s3_put(key: str, body: bytes) -> int:
    """PUT one object with AWS SigV4 (path-style); returns the HTTP status."""
    host = S3_ENDPOINT.split("://", 1)[1]
    now = dt.datetime.now(dt.timezone.utc)
    amz_date, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(body).hexdigest()
    path = f"/{BUCKET}/{key}"
    headers = {"host": host, "x-amz-content-sha256": payload_hash, "x-amz-date": amz_date}
    signed = ";".join(sorted(headers))
    canonical = "\n".join(["PUT", path, "", "".join(f"{k}:{headers[k]}\n" for k in sorted(headers)), signed, payload_hash])
    scope = f"{day}/{REGION}/s3/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    k = _sign(_sign(_sign(_sign(("AWS4" + S3_SECRET_KEY).encode(), day), REGION), "s3"), "aws4_request")
    signature = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
    req = urllib.request.Request(S3_ENDPOINT + path, data=body, method="PUT", headers={
        "x-amz-content-sha256": payload_hash, "x-amz-date": amz_date, "Content-Type": "application/json",
        "Authorization": f"AWS4-HMAC-SHA256 Credential={S3_ACCESS_KEY}/{scope}, SignedHeaders={signed}, Signature={signature}"})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except OSError:
        return 0


class Handler(BaseHTTPRequestHandler):
    server_version = "shop-api"

    def _reply(self, status: int, obj: dict, extra: dict | None = None) -> None:
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        log = {"time": dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds"), "app": "shop-api",
               "method": self.command, "path": self.path, "status": status,
               "client": self.headers.get("X-Forwarded-For", self.client_address[0]),
               "user_agent": self.headers.get("User-Agent", ""),
               "duration_ms": round((time.monotonic() - self._t0) * 1000, 1)}
        log.update(extra or {})
        print(json.dumps(log), flush=True)

    def do_GET(self):  # noqa: N802
        self._t0 = time.monotonic()
        if self.path == "/health":
            self._reply(200, {"status": "ok"})
        elif self.path == "/api/products":
            self._reply(200, {"products": PRODUCTS})
        else:
            self._reply(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        self._t0 = time.monotonic()
        if self.path != "/api/orders":
            self._reply(404, {"error": "not found"})
            return
        try:
            order = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0") or 0)) or b"{}")
        except json.JSONDecodeError:
            self._reply(400, {"error": "invalid json"})
            return
        order_id = str(uuid.uuid4())
        invoice = {"order_id": order_id, "items": order.get("items", []),
                   "created_at": dt.datetime.now(dt.timezone.utc).isoformat()}
        s3_status = s3_put(f"{order_id}.json", json.dumps(invoice).encode())
        status = 201 if s3_status == 200 else 502
        self._reply(status, {"order_id": order_id} if status == 201 else {"error": "invoice storage failed"},
                    {"order_id": order_id, "s3_status": s3_status})

    def log_message(self, *args):  # the JSON line above replaces the default access log
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
