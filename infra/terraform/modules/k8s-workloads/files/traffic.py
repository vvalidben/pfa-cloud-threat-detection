"""Benign traffic generator (CronJob shop-traffic): a few customer visits per run, so the
lab produces realistic application, storage and network logs between attack sessions."""
import json
import random
import time
import urllib.error
import urllib.request

BASE = "http://shop-frontend.shop.svc.cluster.local:8080"

# k3s' network-policy controller admits a new pod's IP only after a few seconds:
# until then connections are refused. Wait for the first successful request.
for _ in range(15):
    try:
        urllib.request.urlopen(BASE + "/", timeout=5).read()
        break
    except (urllib.error.URLError, OSError):
        time.sleep(2)

for _ in range(random.randint(2, 5)):
    for path in ("/", "/api/products"):
        urllib.request.urlopen(BASE + path, timeout=5).read()
    items = random.sample(["TEA-01", "MUG-02", "BAG-03"], k=random.randint(1, 3))
    req = urllib.request.Request(BASE + "/api/orders", data=json.dumps({"items": items}).encode(),
                                 headers={"Content-Type": "application/json", "User-Agent": "pfa-shop-traffic"},
                                 method="POST")
    urllib.request.urlopen(req, timeout=10).read()
