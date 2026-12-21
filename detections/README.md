# detections/

Detection-as-code library (deliverable DEL-05: at least 15 documented rules mapped to MITRE ATT&CK). Results, findings and coverage: [docs/detection-engineering.md](../docs/detection-engineering.md).

```
metadata/DET-xx.yml        SOURCE OF TRUTH per detection (validated against metadata/schema.json)
metadata/schema.json       JSON Schema of the metadata
rules/sigma/DET-xx.yml     Sigma: portable specification (one rule per log source, + correlations)
rules/wazuh/DET-xx.xml     Wazuh implementation, deployed by scripts/siem.py bootstrap
catalogue.csv              GENERATED: one row per detection (all attributes, results, files)
attack-coverage.csv        GENERATED: one row per ATT&CK technique (coverage level, detections)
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

## Lifecycle (`status`)

| Status | Meaning | Enforced by |
|---|---|---|
| `planned` / `optional` | Designed (Sprint 1) | schema, unique ids, known TM/LS ids |
| `implemented` | Sigma + Wazuh rules + tests exist, and **the tests pass in `wazuh-logtest`** | validate.py (files, variants = XML, every alerting rule has a positive case, negatives expect no alert); `test_detections.py logtest` |
| `validated` | The tests also pass **end to end in the live SIEM**; results in `validation:` | `test_detections.py live`; schema requires `validation` |
| `deprecated` | Kept for history | schema requires `superseded_by` |

A rule is never "validated" because it parses: `validate.py` checks structure, `scripts/test_detections.py` proves behaviour.

## Implemented detections (Sprint 7)

| Detection | Name | Severity | Sources | Status |
|---|---|---|---|---|
| DET-01 | Multiple failed authentication attempts | Medium | LS-01 | validated |
| DET-07 | Unauthorized privilege escalation | High | LS-06, LS-01, LS-14/15 | validated |
| DET-12 | Public cloud storage exposure | High | LS-10, LS-14/15 | validated |
| DET-15 | Suspicious IAM activity | Medium | LS-14/15, LS-10, LS-06 | validated |
| DET-16 | Cloud audit logging disabled or modified | High | LS-14/15, LS-06, LS-10 | validated |

DET-A1 to A4 (AWS only) are `deprecated`: merged into DET-16, 15, 07 and 12, which cover AWS and the private cloud.

## Adding or implementing a detection

1. Edit `metadata/DET-xx.yml` (ids from its block, every Sprint 7 attribute: description, severity, fields, ATT&CK, false positives, investigation, response, tests).
2. Write `rules/sigma/DET-xx.yml` and `rules/wazuh/DET-xx.xml` (conventions: [rules/README.md](rules/README.md)).
3. Add `tests/detections/DET-xx/positive.json` and `negative.json` ([format](../tests/detections/README.md)).
4. Deploy and test:
   ```
   python scripts/siem.py bootstrap
   python scripts/test_detections.py logtest --only DET-xx
   python scripts/test_detections.py live --only DET-xx
   ```
5. Set the status and `validation`, then run `python scripts/build_detection_catalogue.py`, `python scripts/build_matrix.py` and `python scripts/validate.py`.
