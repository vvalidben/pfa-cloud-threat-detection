# infra/

Everything that **creates** the lab and the platform. Configuration that runs *inside* components lives in `config/`.

| Path | Tool | Creates | Status |
|---|---|---|---|
| `terraform/` | Terraform | Hyper-V network + VMs with cloud-init (`envs/lab`), K8s baseline (`envs/k8s-baseline`), optional AWS (`envs/aws`); later: workloads, MinIO identities | ✅ Sprint 3 (planned, not applied) |
| `ansible/` | Ansible (run from WSL) | VM configuration: users, sshd, auditd, chrony, Wazuh agents, Suricata, k3s + audit policy, deliberate weaknesses | ready |
| `host/` | PowerShell / bash | One-time host bootstrap (Hyper-V role, base image) and the host-network and VM scripts called by Terraform (DEC-015) | ✅ Sprint 3 |
| `docker/` | Docker Compose | Wazuh, n8n, TheHive (profiles `detect`, `respond`) | added with the first compose file |

Design reference: [docs/architecture.md §10](../docs/architecture.md#10-infrastructure-as-code-ownership).

## Rules
- **No state or secrets in Git.** `*.tfstate`, `.terraform/`, `*.tfvars`, `.vagrant/` are git-ignored and rejected by `scripts/validate.py`. Share example values as `*.tfvars.example`.
- Secrets come from `.env` (see `scripts/init_env.py`), never hard-coded.
- Every target created here must be inside the allow-list (`tests/attack-scenarios/allowlist.yml`).
- Changes that alter the architecture (IPs, ports, identities) update `docs/architecture.md` in the same pull request.
