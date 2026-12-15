# Diagrams

The `.mmd` files in this folder are the **single source of truth** for every architecture diagram. Documents embed them between `<!-- diagram: NAME -->` and `<!-- /diagram -->` markers.

| File | Shows | Embedded in |
|---|---|---|
| `01-overall-architecture.mmd` | The five layers and how data flows between them | architecture.md §2 |
| `02-cloud-infrastructure.mmd` | VMs, k3s namespaces, workloads, MinIO buckets and identities, optional AWS resources, deliberate weaknesses V-xx | architecture.md §3 |
| `03-network-topology.mmd` | Trust zones Z0-Z5, subnets, IPs, ports, trust boundaries TB1-TB7 | architecture.md §4 |
| `04-log-pipeline.mmd` | Log sources LS-xx → collection → Wazuh → indexer | architecture.md §6 |
| `05-detection-workflow.mmd` | Runtime detection path and the detection-as-code lifecycle | architecture.md §7 |
| `06-incident-response.mmd` | Alert → SOAR → case → containment sequence | architecture.md §8 |
| `07-attack-chain.mmd` | Reference attack chains with ATT&CK IDs and detections | threat-model.md §5 |

## Workflow

1. Edit the `.mmd` file only.
2. Run `python scripts/sync_diagrams.py` to refresh the embedded copies.
3. CI runs `python scripts/sync_diagrams.py --check` and fails if a document is stale.

Optional local rendering: `npx @mermaid-js/mermaid-cli -i 03-network-topology.mmd -o out.svg`. All diagrams were render-tested with mermaid-cli 11.4.2 on 2026-12-15.
