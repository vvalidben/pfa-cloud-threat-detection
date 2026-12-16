# config/collectors/

Configuration of everything that produces or ships logs (layer L2). Log source IDs refer to [docs/architecture.md §6.1](../../docs/architecture.md#61-log-source-inventory); details and formats in [docs/cloud-audit-logging.md](../../docs/cloud-audit-logging.md).

| Path | Source | Deployed by | State |
|---|---|---|---|
| `k8s-audit/policy.yaml` | Kubernetes API audit policy (LS-06): Metadata for secrets/configmaps/tokens, RequestResponse for RBAC writes | `infra/ansible/roles/k3s` | ✅ Sprint 4 |
| `k8s-audit/k3s-config.yaml` | k3s server: audit flags, 7-day rotation, secrets encryption at rest | `roles/k3s` | ✅ Sprint 4 |
| `auditd/50-pfa.rules.j2` | Linux audit rules (LS-02), keys used by detections and the verifier | `roles/audit_logging` | ✅ Sprint 4 |
| `journald/50-pfa.conf` | journald retention (LS-01) | `roles/audit_logging` | ✅ Sprint 4 |
| `logrotate/pfa-json` | rotation of `/var/log/pfa/*.json` | `roles/audit_logging` | ✅ Sprint 4 |
| `minio/audit-webhook.env` | MinIO storage-access audit → Fluent Bit (LS-10) | MinIO StatefulSet | ✅ config; ⏳ workload sprint |
| ~~`wazuh-agent/`~~ | moved to [`config/agents/`](../agents/) (agent base config + group `agent.conf`, mounted into the manager) | `roles/wazuh_agent`, `scripts/siem.py` | ✅ Sprint 5 |
| `falco/`, `fluent-bit/` | Helm values and custom rules (LS-07, LS-08/09/11) | Terraform (helm) | ⏳ collection sprint |

Suricata is configured by `roles/network_flow_logging` through targeted edits of the packaged `suricata.yaml` (HOME_NET, interface, community-id), not by a copy of the whole file.

## Rules
- Any change to what is collected updates the matching `detections/metadata/DET-*.yml` and, for a new source, `docs/architecture.md` §6.1.
- Never raise the K8s audit level for `secrets` or `configmaps` above `Metadata` (SC-22).
