# config/collectors/

Configuration of everything that produces or ships logs (layer L2). Log source IDs refer to [docs/architecture.md §6.1](../../docs/architecture.md#61-log-source-inventory).

```
wazuh-agent/               shared agent.conf per group: bastion, web, k3s (LS-01..05, LS-07, LS-10, LS-11, LS-13)
k8s-audit/policy.yaml      kube-apiserver audit policy (LS-06): Metadata for secrets, never Request
falco/                     Helm values + custom rules (DET-10, DET-11) → /var/log/pfa/falco.json (LS-07)
fluent-bit/                Helm values: http input for MinIO audit (LS-10), CRI tail → containers.json (LS-08/09/11)
suricata/                  suricata.yaml overrides, HOME_NET, enabled rule categories (LS-05)
```

## Rules
- Any change to what is collected updates the matching `detections/metadata/DET-*.yml` (log sources) and, if a new source appears, `docs/architecture.md` §6.1.
- Never raise the K8s audit level for `secrets` or `configmaps` above `Metadata` (SC-22).
