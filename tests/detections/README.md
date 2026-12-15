# tests/detections/

Synthetic events proving each detection fires (and does not over-fire).

```
DET-xx/positive.log | .json   events that MUST produce the DET-xx alert (rule id from the metadata)
DET-xx/negative.log | .json   look-alike benign events that MUST NOT produce it
```

- Events are **synthetic or sanitised**: lab IPs, lab usernames, documentation-example keys only (`AKIAIOSFODNN7EXAMPLE`). Never paste real production or personal data.
- Keep files small (a few events each); the repository rejects files over 1 MB.
- Runner (added with the first implemented rule): replays each file through `wazuh-logtest` in the manager container and asserts on the rule id.
