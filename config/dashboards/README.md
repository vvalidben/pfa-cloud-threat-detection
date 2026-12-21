# config/dashboards/

SOC dashboards of the Wazuh dashboard (OpenSearch Dashboards 2.19.7), Sprint 6. Guide: [docs/dashboard-guide.md](../../docs/dashboard-guide.md).

```
pfa-soc-dashboards.ndjson   EXPORT of the deployed objects (8 dashboards, their visualizations,
                            11 saved searches, 4 index patterns), produced by the dashboard
                            API (_export): importable in any OpenSearch Dashboards 2.x
```

The source of truth is the generator `scripts/dashboards.py`. It reads the live field list of every index pattern and **refuses to build a panel on a field that has no indexed data**.

```powershell
python scripts/dashboards.py check    # validate the field references against the live indices
python scripts/dashboards.py deploy   # build + import (overwrite) as the indexer admin
python scripts/dashboards.py export   # refresh pfa-soc-dashboards.ndjson from the deployed objects
python scripts/dashboard_screenshots.py   # render every dashboard in Chrome (as pfa-viewer), check panels, screenshots
```

Manual import (UI): *Dashboards Management → Saved objects → Import → pfa-soc-dashboards.ndjson*.

## Rules
- Change a dashboard in `scripts/dashboards.py`, then run `deploy` and `export`. Edits made only in the UI are lost on the next deploy.
- Object IDs are stable (`pfa-d-*` dashboards, `pfa-v-*` visualizations, `pfa-s-*` searches), so re-imports overwrite instead of duplicating.
- The index-pattern IDs are the ones the Wazuh app expects (`wazuh-alerts-*`, …), so the app reuses them instead of creating duplicates.
