# infra/

Everything that **creates** the lab and the platform. Configuration that runs *inside* components lives in `config/`.

| Path | Tool | Creates | Status |
|---|---|---|---|
| `terraform/` | Terraform | K8s objects (namespaces, RBAC, PSA, NetworkPolicies, workloads, Helm releases), MinIO users/policies/buckets, optional AWS track | ready |
| `ansible/` | Ansible (run from WSL) | VM configuration: users, sshd, auditd, chrony, Wazuh agents, Suricata, k3s + audit policy, deliberate weaknesses | ready |
| `vagrant/` | Vagrant (hyperv provider) | vm-bastion, vm-web, vm-k3s, vm-attacker | added with the first Vagrantfile |
| `host/` | PowerShell | Hyper-V switch `pfa-lab`, NetNat (build/run mode), Windows Firewall rules | added with the first script |
| `docker/` | Docker Compose | Wazuh, n8n, TheHive (profiles `detect`, `respond`) | added with the first compose file |

Design reference: [docs/architecture.md §10](../docs/architecture.md#10-infrastructure-as-code-ownership).

## Rules
- **No state or secrets in Git.** `*.tfstate`, `.terraform/`, `*.tfvars`, `.vagrant/` are git-ignored and rejected by `scripts/validate.py`. Share example values as `*.tfvars.example`.
- Secrets come from `.env` (see `scripts/init_env.py`), never hard-coded.
- Every target created here must be inside the allow-list (`tests/attack-scenarios/allowlist.yml`).
- Changes that alter the architecture (IPs, ports, identities) update `docs/architecture.md` in the same pull request.
