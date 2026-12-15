# detections/

Detection-as-code library (deliverable DEL-05: at least 15 documented rules mapped to MITRE ATT&CK).

```
metadata/DET-xx.yml        SOURCE OF TRUTH per detection (validated against metadata/schema.json)
metadata/schema.json       JSON Schema of the metadata
rules/sigma/DET-xx.yml     Sigma rule: portable specification
rules/wazuh/DET-xx.xml     Wazuh implementation (custom rule ids 100100-100399)
../tests/detections/DET-xx/positive.* and negative.*   synthetic test events
```

`docs/log-source-matrix.csv` is **generated** from `metadata/`: run `python scripts/build_matrix.py` after editing metadata. CI fails if it is stale.

## Lifecycle (`status` field)

| Status | Meaning | Enforced by `scripts/validate.py` |
|---|---|---|
| `planned` / `optional` | Designed (Sprint 1) | schema, unique rule id, known TM/LS IDs |
| `implemented` | Sigma + Wazuh rule + positive/negative tests exist | files exist, Sigma has `attack.txxxx` tags for every technique, Wazuh XML well-formed and contains the rule id |
| `validated` | Also triggered by a purple-team detonation (Sprint 5) | as above; evidence in the attack test report |
| `deprecated` | Kept for history | — |

## Adding or implementing a detection
1. Edit (or add) `metadata/DET-xx.yml`; take the next free rule id: `1001xx` local, `1002xx` AWS.
2. Write `rules/sigma/DET-xx.yml` and `rules/wazuh/DET-xx.xml` (each Wazuh rule carries `<mitre><id>` and the `pfa_det` group).
3. Add `tests/detections/DET-xx/positive.*` (must alert) and `negative.*` (must not).
4. Set `status: implemented`, run `python scripts/build_matrix.py` and `python scripts/validate.py`.
