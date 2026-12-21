#!/usr/bin/env python3
"""Render every PFA SOC dashboard in a real browser, check each panel, save screenshots.

    python scripts/dashboard_screenshots.py            # all dashboards -> docs/img/dashboards/
    python scripts/dashboard_screenshots.py pfa-d-iam  # one dashboard

Proves the dashboards actually render (an import can succeed while a panel fails in
the browser) and produces the images for docs/dashboard-guide.md.
- Logs in as the read-only analyst pfa-viewer (least privilege also demonstrated).
- TLS stays verified: Chrome is told to accept ONLY the deployment's dashboard
  certificate, pinned by its SPKI SHA-256 (no "ignore certificate errors").
- Uses the installed Google Chrome through Playwright (dev dependency).
Exit code 1 if any panel shows a rendering error.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "img" / "dashboards"
CERT = ROOT / "config" / "siem" / ".runtime" / "certs" / "wazuh.dashboard.pem"
BASE = "https://wazuh.dashboard:8443"
DASHBOARDS = ["pfa-d-cloud", "pfa-d-security", "pfa-d-iam", "pfa-d-auth", "pfa-d-storage",
              "pfa-d-network", "pfa-d-threat", "pfa-d-health"]


def _der_items(data: bytes, pos: int, end: int):
    """Yield (start, header_len, content_len) of the DER elements in data[pos:end]."""
    while pos < end:
        length, hdr = data[pos + 1], 2
        if length & 0x80:
            n = length & 0x7F
            length, hdr = int.from_bytes(data[pos + 2:pos + 2 + n], "big"), 2 + n
        yield pos, hdr, length
        pos += hdr + length


def spki_sha256(pem_path: Path) -> str:
    """Base64 SHA-256 of the certificate's SubjectPublicKeyInfo (Chrome SPKI pin format)."""
    der = base64.b64decode("".join(ln for ln in pem_path.read_text().splitlines() if "-----" not in ln))
    cert_start, cert_hdr, cert_len = next(_der_items(der, 0, len(der)))
    tbs_start, tbs_hdr, tbs_len = next(_der_items(der, cert_start + cert_hdr, cert_start + cert_hdr + cert_len))
    fields = list(_der_items(der, tbs_start + tbs_hdr, tbs_start + tbs_hdr + tbs_len))
    offset = 1 if der[fields[0][0]] == 0xA0 else 0  # explicit [0] version present
    s, h, ln = fields[5 + offset]  # serial, sigalg, issuer, validity, subject -> SPKI
    return base64.b64encode(hashlib.sha256(der[s:s + h + ln]).digest()).decode()


def main() -> int:
    from playwright.sync_api import sync_playwright  # noqa: PLC0415 - dev dependency

    spec = importlib.util.spec_from_file_location("pfa_siem", ROOT / "scripts" / "siem.py")
    siem = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(siem)
    env = siem.load_env()
    targets = sys.argv[1:] or DASHBOARDS
    OUT.mkdir(parents=True, exist_ok=True)
    failures = 0
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome", args=[
            "--host-resolver-rules=MAP wazuh.dashboard 127.0.0.1",
            f"--ignore-certificate-errors-spki-list={spki_sha256(CERT)}"])
        ctx = browser.new_context(viewport={"width": 1680, "height": 1050}, device_scale_factor=1,
                                  http_credentials={"username": "pfa-viewer", "password": env["WAZUH_VIEWER_PASSWORD"]})
        page = ctx.new_page()
        # Form login (the security plugin's login page), then reuse the session cookie.
        page.goto(f"{BASE}/app/login", wait_until="networkidle")
        page.wait_for_selector("input[data-test-subj='user-name']", timeout=60000)  # rendered client-side
        page.fill("input[data-test-subj='user-name']", "pfa-viewer")
        page.fill("input[data-test-subj='password']", env["WAZUH_VIEWER_PASSWORD"])
        page.click("button[data-test-subj='submit']")
        page.wait_for_url(lambda url: "/app/login" not in url, timeout=60000)
        page.wait_for_timeout(5000)
        for did in targets:
            page.goto(f"{BASE}/app/dashboards#/view/{did}", wait_until="networkidle")
            page.wait_for_selector("[data-test-subj='dashboardPanel']", timeout=90000)
            page.wait_for_timeout(12000)  # let every visualization finish rendering
            title = page.title()
            panels = page.locator("[data-test-subj='dashboardPanel']").count()
            errors = page.locator("[data-test-subj='dashboardPanel'] .embPanel__error, "
                                  "[data-test-subj='dashboardPanel'] [data-test-subj='embeddableError'], "
                                  "[data-test-subj='dashboardPanel'] .visError")
            n_err = errors.count()
            empty = page.locator("[data-test-subj='dashboardPanel'] [data-test-subj='visNoResult'], "
                                 "[data-test-subj='dashboardPanel'] .visNoResult").count()
            texts = [errors.nth(i).inner_text()[:120].replace("\n", " ") for i in range(min(n_err, 5))]
            page.screenshot(path=str(OUT / f"{did}.png"), full_page=True)
            status = "OK" if n_err == 0 else "ERRORS"
            print(f"{status:6} {did:16} panels={panels:2} errors={n_err} no-result-panels={empty}  ({title})")
            for t in texts:
                print("        ", t)
            failures += n_err
        browser.close()
    print(f"screenshots: {OUT.relative_to(ROOT).as_posix()}/")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
