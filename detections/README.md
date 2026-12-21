# detections/

Detection-as-code library (deliverable DEL-05: at least 15 documented rules mapped to MITRE ATT&CK). Results, findings and coverage: [docs/detection-engineering.md](../docs/detection-engineering.md).

```
metadata/DET-xx.yml        SOURCE OF TRUTH per detection (validated against metadata/schema.json)
metadata/schema.json       JSON Schema of the metadata
rules/sigma/DET-xx.yml     Sigma: portable specification (one rule per log source, + correlations)
rules/wazuh/DET-xx.xml     Wazuh implementation, deployed by scripts/siem.py bootstrap
catalogue.csv              GENERATED: one row per detection (all attributes, stage reached, evidence)
attack-coverage.csv        GENERATED: one row per ATT&CK technique (highest stage, detections, gaps)
coverage-matrix.csv        GENERATED: detections x telemetry sources (alerting rules per source)
../tests/detections/DET-xx/{positive,negative}.json   test events (real where possible) + expected rule
```

Generated files: `python scripts/build_detection_catalogue.py` (catalogue + coverage) and `python scripts/build_matrix.py` (`docs/log-source-matrix.csv`). CI fails if any of them is stale.

## Rule ids

One block of ten per detection, primary alert first:
- DET-NN → `1010NN0`-`1010NN9` (DET-07 → 101070-101079);
- DET-An → `1019n0`-`1019n9`.

`100100`-`100199` belong to the ingestion, visibility and tuning rules (`config/siem/wazuh/rules/`). The validator rejects:
- an id defined twice anywhere;
- an id outside its detection's block;
- metadata `wazuh.variants` that differ from the XML.

## Lifecycle (`status`): five stages, each proven

| Status | Proven by | Where the proof is |
|---|---|---|
| `planned` / `optional` | designed (Sprint 1) | metadata only |
| `documented` | complete metadata: description, severity, ATT&CK, telemetry (required and missing), logic, false positives, investigation, response, test plan | schema |
| `implemented` | Sigma + Wazuh rules + positive/negative cases; validator-clean (variants = XML, every alerting rule has a positive case, no id collision) | `scripts/validate.py` |
| `deployed` | every rule of the file is loaded by the running manager (API rule list + no load warning since the last ruleset load) | `test_detections.py deployed` |
| `tested` | every wazuh-logtest case passes (rule engine, real or derived events) | `test_detections.py logtest` |
| `verified` | the live scenarios pass end to end: real events in the lab, alert found (or rightly absent) in the index | `test_detections.py live` |
| `deprecated` | kept for history; `superseded_by` names the replacement | schema |

**Where the evidence goes:**
- `reports/detection-test-results.csv` holds all results. It is generated from the evidence files (`test_detections.py report`), never typed by hand.
- `catalogue.csv` shows the stage each detection reached, with that evidence.
- The false-positive replay of real lab telemetry (`test_detections.py corpus`) is reported per detection.

A rule is never "tested" or "verified" because it parses: `validate.py` checks structure, `scripts/test_detections.py` proves behaviour.

## Detections built (Sprints 7-8)

| Detection | Name | Severity | Sources | Stage |
|---|---|---|---|---|
| DET-01 | Multiple failed authentication attempts | Medium | LS-01 | verified |
| DET-07 | Unauthorized privilege escalation | High | LS-06, LS-01, LS-14/15 | verified |
| DET-12 | Public cloud storage exposure | High | LS-10, LS-14/15 | verified |
| DET-15 | Suspicious IAM activity | Medium | LS-14/15, LS-10, LS-06 | verified |
| DET-16 | Cloud audit logging disabled or modified | High | LS-14/15, LS-06, LS-10 | verified |
| DET-19 | Suspicious cloud API enumeration | Medium | LS-06, LS-10, LS-14/15 | verified |
| DET-03 | Unusual privileged identity creation | High | LS-01, LS-02, LS-06, LS-14/15 | verified |
| DET-13 | Abnormal object storage access | Medium | LS-10 | verified |
| DET-22 | Suspicious outbound network activity | Medium | LS-05 | verified |
| DET-06 | Unusual cloud resource creation | High | LS-06, LS-14/15 | verified |
| DET-23 | Suspicious Linux process execution | High | LS-01, LS-02 | verified |
| DET-21 | Monitoring agent disabled | High | LS-12, LS-02, LS-01 | verified |
| DET-24 | Firewall or security group modification | Medium | LS-01, LS-02, LS-06, LS-14/15 | verified |
| DET-09 | Container runtime anomalies | High | LS-07 | verified |
| DET-14 | Suspicious access patterns | Medium | LS-10, LS-06, LS-14/15 | verified |
| DET-18 | Connection from an IP with a bad threat-intelligence reputation (Sprint 9) | High | LS-16 (AbuseIPDB), LS-05, LS-01, LS-14/15 | verified |

All 15 detections are `verified`: every live scenario passed against the lab and was found in the SIEM index on 2026-12-21 ([docs/detection-engineering.md](../docs/detection-engineering.md), `reports/detection-test-results.csv`). DET-A1 to A5 (AWS only) are `deprecated`, merged into DET-16, 15, 07, 12 and 19.

## Adding or implementing a detection

1. Edit `metadata/DET-xx.yml` (ids from its block, every Sprint 7 attribute: description, severity, fields, ATT&CK, false positives, investigation, response, tests).
2. Write `rules/sigma/DET-xx.yml` and `rules/wazuh/DET-xx.xml` (conventions: [rules/README.md](rules/README.md)).
3. Add `tests/detections/DET-xx/positive.json` and `negative.json` ([format](../tests/detections/README.md)).
4. Deploy and test (bootstrap reloads the ruleset without restarting the manager):
   ```
   python scripts/siem.py bootstrap
   python scripts/test_detections.py deployed
   python scripts/test_detections.py logtest --only DET-xx
   python scripts/test_detections.py live --only DET-xx      # lab VMs up
   python scripts/test_detections.py corpus                  # false-positive replay of real telemetry
   python scripts/test_detections.py report                  # -> reports/detection-test-results.csv
   ```
5. Set the status the evidence supports and fill `validation`. Then run:
   ```
   python scripts/build_detection_catalogue.py
   python scripts/build_matrix.py
   python scripts/validate.py
   ```
