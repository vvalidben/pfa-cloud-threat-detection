# detections/rules/

| Folder | Format | Naming | Notes |
|---|---|---|---|
| `sigma/` | [Sigma](https://github.com/SigmaHQ/sigma-specification) YAML | `DET-xx.yml` | One document per log source, plus Sigma v2 correlation rules (DET-01). Each `id` is a UUID. `tags` include the tactic and `attack.txxxx[.xxx]` for every technique of the metadata. Checked with `sigma check` (0 issues required) against the current ATT&CK release (20.1) |
| `wazuh/` | Wazuh rules XML | `DET-xx.xml` | One `<group name="pfa_det,det_xx,...">` per file. Ids from the detection's block. Every alerting rule starts its description with the DET id and carries `<mitre>`. No DOCTYPE/ENTITY |

The Sigma rule is the *specification*; the Wazuh rule is the *implementation*. Translation is manual (no Wazuh backend for pySigma, architecture AL-11), so the tests in `tests/detections/` keep the two consistent.

## Wazuh engine rules learned the hard way (see docs/detection-engineering.md §4)

- **Load order.** Wazuh loads rule files sorted by file name across all rule directories. `siem.py bootstrap` installs these files as `etc/rules/zz_pfa_det_DET-xx.xml`, so they load after the `pfa_*.xml` rules they extend (K8s audit base 100110, MinIO base 100140).
- **Competing rules.** Rules that compete for the same event run highest level first. Detections use levels 10-12 to run before the visibility rules (3-5) and the built-in correlations (10). They also keep the visibility groups, so the dashboards still count the events.
- **Negated fields.** A negated `<field>` never matches an absent field. Express outcomes ("refused") and exclusions ("expected") as **child rules** (refused: child requiring `errorCode` / `403`; expected: level-0 child).
- **Correlations.** `<if_matched_group>` correlations never fire in 4.14.11, and `<if_matched_sid>` takes one id. Correlate per parent rule.
- **AWS events.** Many security-relevant AWS events are missing from `etc/lists/amazon/aws-eventnames`, so the stock rule 80202 never sees them. AWS detections hang under the base 80200.
- **MITRE data.** Wazuh's bundled ATT&CK data predates v20 (no T1685, no T1098.006). Use the pre-v20 id or the parent technique in `<mitre>`, and the current id in the metadata and Sigma (`legacy_techniques`).
