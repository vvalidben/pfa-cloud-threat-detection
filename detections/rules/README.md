# detections/rules/

| Folder | Format | Naming | Notes |
|---|---|---|---|
| `sigma/` | [Sigma](https://github.com/SigmaHQ/sigma-specification) YAML | `DET-xx.yml` | `id` = a UUID, `tags` include `attack.<tactic>` and `attack.txxxx[.xxx]` for every technique in the metadata; validated with `sigma check` |
| `wazuh/` | Wazuh rules XML | `DET-xx.xml` | One `<group name="pfa_det,...">` per file; rule ids from the metadata (`1001xx` local, `1002xx` AWS, `1003xx` helpers); `<mitre><id>` on every rule; description starts with the DET id; no DOCTYPE/ENTITY |

The Sigma rule is the *specification*; the Wazuh rule is the *implementation*. Translation is manual (architecture AL-11), so the positive/negative tests in `tests/detections/` are what keep them consistent.
