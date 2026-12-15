# config/dashboards/

Exported Wazuh dashboard saved objects (NDJSON): visualisations, dashboards and saved searches only, never data.

| File (planned) | Dashboard | Requirement |
|---|---|---|
| `lab-health.ndjson` | Agents, last event per source, ingestion rate | PH2-05 |
| `soc-overview.ndjson` | Alerts by level, DET, host, timeline | ARC-05a |
| `attack-coverage.ndjson` | Alerts by ATT&CK tactic/technique | PH3-07 |

Export: Dashboard → Stack Management → Saved objects → Export (uncheck "include related objects" only if references are already exported). Import the same way after a rebuild.
