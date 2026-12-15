# Installation prerequisites

> What each partner needs **before** building the lab. Nothing here creates infrastructure.
> Exact versions: [versions.md](versions.md). Architecture context: [architecture.md §9-§10](architecture.md#9-capacity-and-deployment-profiles).

## 1. Hardware and OS

| Item | Minimum | Notes |
|---|---|---|
| OS | Windows 11 **Pro/Enterprise/Education** | Hyper-V is not available on Home edition |
| CPU | 4 cores with virtualisation (VT-x/AMD-V) enabled in firmware | Reference machine: 14 cores |
| RAM | 16 GB | `detect` ≈ 12.2 GB, `respond` ≈ 14.2 GB; full E2E demo ≈ 15.9 GB (two-machine variant recommended) |
| Free disk | 60 GB | VM disks ~25 GB, Docker images ~10 GB, indices ≤ 30 GB |

Enable the Windows features (elevated PowerShell, then reboot):

```powershell
Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All
wsl --install -d Ubuntu-24.04
```

## 2. Windows-side software

| Tool | Why | Install (winget; check IDs with `winget search <name>`) |
|---|---|---|
| Git | Version control | `winget install Git.Git` |
| Python 3.12 | Validation scripts, pre-commit | `winget install Python.Python.3.12` |
| Docker Desktop (WSL2 backend) | Wazuh, n8n, TheHive | `winget install Docker.DockerDesktop` |
| Terraform 1.17.2 | Hyper-V network + VMs, K8s baseline, optional AWS | `winget install Hashicorp.Terraform --version 1.17.2` |
| kubectl, Helm | Kubernetes access | `winget install Kubernetes.kubectl Helm.Helm` |
| VS Code (optional) | Editor; `.editorconfig` is honoured | `winget install Microsoft.VisualStudioCode` |

`terraform apply`/`destroy` of `envs/lab` needs an **elevated** terminal (host network script). One-time host preparation (WinRM loopback identity, base image): [cloud-infrastructure.md §10](cloud-infrastructure.md#10-dependencies).

## 3. WSL2 (Ubuntu 24.04) software

Ansible has no Windows control node, so it runs from WSL:

```bash
sudo apt update && sudo apt install -y python3-venv git openssh-client qemu-utils
cd /mnt/c/<path-to-repo>
python3 -m venv .venv-wsl && . .venv-wsl/bin/activate
pip install -r requirements-ansible.txt
```

`.wslconfig` (in `%UserProfile%`) caps WSL2/Docker memory so the VMs keep theirs:

```ini
[wsl2]
memory=6GB
networkingMode=mirrored
```

## 4. Repository setup (both partners)

```powershell
git clone <private-repo-url>; cd <repo>
py -3.12 -m venv .venv
.venv\Scripts\activate
pip install -r requirements-dev.txt
pre-commit install            # gitleaks + yamllint + repo validation on every commit
python scripts/init_env.py    # creates .env with random secrets (git-ignored)
python scripts/validate.py    # everything should PASS or SKIP
```

Then fill in the empty values in `.env` (API keys) when the matching sprint starts.

## 5. Accounts (all free)

| Account | Needed from | Notes |
|---|---|---|
| GitHub (private repository) | now | Enable branch protection on `main` and secret scanning |
| AbuseIPDB, AlienVault OTX | detection sprint (TI) | Free API keys → `.env` |
| Telegram bot (via @BotFather) | response sprint | Bot token + chat id → `.env` |
| AWS (Free plan) | only after the explicit "go" (DEC-001) | MFA on root; no access keys for root |

## 6. Verify

```powershell
git --version; python --version; docker version; terraform version; kubectl version --client; helm version
Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V | Select-Object State
wsl -l -v
```

Compare the reported versions with [versions.md](versions.md) and record any deviation there.
