# tests/detections/

Test events proving each detection fires, and does not fire on look-alike benign activity.

```
DET-xx/positive.json   cases that MUST produce a DET-xx alert
DET-xx/negative.json   look-alike benign cases that MUST NOT (and must reach their normal rule)
test_detection_framework.py   offline pytest: metadata, files, fixtures, validator guards
```

## Case format

```json
{"name": "...", "origin": "real: vm-web journald 2026-12-21", "source": "LS-01",
 "log_format": "syslog | json", "location": "journald | /var/log/pfa/minio-audit.json | ...",
 "wrap": "cloudtrail",              // optional: event = {file, record} from the flaws.cloud dataset
 "events": ["...", {...}],
 "expect": ["101010"],              // positive: a DET rule; negative: the benign rule it falls to
 "expect_first_at": 15,             // optional (positive): 1-based event that must raise the FIRST alert
 "live": "silent"}                  // optional (negative): no alert at all by design (live check: absence + later record)
```

`origin` must start with one of:
- `real`: captured in the lab, or the public flaws.cloud CloudTrail dataset;
- `derived`: a real record with the edited fields named;
- `synthetic`: only where the lab cannot produce the event.

**Data rules:**
- Events are lab or public-dataset data. MinIO `Authorization` headers and the root key id are redacted.
- No credential, token, PEM or personal data. The offline tests check this.
- Keep files small; the repository rejects files over 1 MB.

## Running

```
python scripts/test_detections.py logtest            # every case through wazuh-logtest (one session per case)
python scripts/test_detections.py live               # real events in the lab + CloudTrail replay, alerts required in the index
python -m pytest tests/detections                    # offline consistency checks
```

The SIEM must be up for `logtest` and `live`; the lab VMs (vm-web, vm-k3s) must also be up for `live`. Evidence goes to `reports/raw/detection-tests-*.json` (git-ignored). Results: [docs/detection-engineering.md](../../docs/detection-engineering.md).
