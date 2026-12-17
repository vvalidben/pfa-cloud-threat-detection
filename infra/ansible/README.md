# infra/ansible/

Configuration of the Hyper-V VMs after Terraform creates them. **Run from WSL2 only**: Ansible has no Windows control node.

WSL2's default NAT network has **no route** to the lab switch. Use mirrored networking: WSL then shares the host's `10.10.10.1` interface. Calling the Windows `ssh.exe` from WSL was tried and dropped, because it hung on a connection for hours.

```ini
# C:\Users\<you>\.wslconfig   (then: wsl --shutdown; revert by deleting the file)
[wsl2]
networkingMode=mirrored
```

```bash
# one-time, in WSL
python3 -m venv ~/.venvs/pfa-ansible && ~/.venvs/pfa-ansible/bin/pip install -r requirements-ansible.txt
install -d -m 700 ~/.ssh && install -m 600 /mnt/c/Users/<you>/.ssh/pfa_lab_ed25519 ~/.ssh/   # DrvFs keys are 0777: ssh refuses them
# every run (repo root, lab in BUILD mode so packages can be downloaded)
export ANSIBLE_CONFIG="$PWD/infra/ansible/ansible.cfg"                 # /mnt/c is world-writable: must be explicit
~/.venvs/pfa-ansible/bin/ansible-playbook -i infra/ansible/inventory/hosts.yml infra/ansible/logging.yml \
  -e ansible_ssh_private_key_file=~/.ssh/pfa_lab_ed25519
# then, from Windows: python scripts/verify-cloud-logging.py --target local
```

The admin kubeconfig lands in WSL (`~/.kube/pfa-lab.kubeconfig`, 0600). To use it from Windows, copy it to `%USERPROFILE%\.kube\` (it stays in Z0).

## Layout
```
ansible.cfg                       SSH accept-new for fresh VMs, pipelining
inventory/hosts.yml               static lab inventory (non-secret IPs; same as `terraform output ansible_inventory`)
inventory/host_vars/vm-bastion.yml  extra audit watches (devops, its kubeconfig)
inventory/local*                  personal overrides: git-ignored
logging.yml                       Sprint 4 playbook: allow-list assertion → audit_logging → network_flow_logging → k3s
roles/audit_logging               auditd + PFA rules, canary file, journald retention, /var/log/pfa + logrotate
roles/network_flow_logging        Suricata on vm-web: HOME_NET, lab0, community-id, flow records, config test
roles/k3s                         pinned + SHA-256-verified k3s binary, audit policy, secrets encryption, admin kubeconfig → control node
siem_agents.yml                   Sprint 5 playbook: allow-list assertion → wazuh_agent (bastion, web, k3s; never the attacker)
roles/wazuh_agent                 offline install of the pinned agent .deb (SHA-256 checked on the VM), dpkg hold,
                                  base config from config/agents/, password enrollment, waits until connected
workloads.yml                     allow-list assertion → web_legacy (vm-web)
roles/web_legacy                  legacy Nginx site (C-11, LS-04): combined access log, default site disabled; first run in build mode
```
Planned role: `weaknesses` (V-01, V-02, V-03, each tagged, isolated in one role).

### Running in run mode (no Internet in the lab)
- **`siem_agents.yml`** never downloads anything. The agent package is downloaded once on the host into `C:\pfa-lab\packages\` (`/mnt/c/pfa-lab/packages` in WSL), and its hash is pinned in `roles/wazuh_agent/defaults/main.yml`.
- **`logging.yml`** installs packages only when they are missing (`package_facts`), so re-runs work offline. A first install needs build mode.
- **Enrollment password.** It is exported from `.env` on the controller and never printed or stored in Git:
  ```bash
  WAZUH_ENROLLMENT_PASSWORD="$(grep '^WAZUH_ENROLLMENT_PASSWORD=' .env | cut -d= -f2-)"; export WAZUH_ENROLLMENT_PASSWORD
  ~/.venvs/pfa-ansible/bin/ansible-playbook -i infra/ansible/inventory/hosts.yml infra/ansible/siem_agents.yml \
    -e ansible_ssh_private_key_file=~/.ssh/pfa_lab_ed25519
  ```

## Rules
- Configuration content lives in `config/collectors/`; roles only deploy it (`audit_logging_config_root`, `k3s_config_root`).
- Every play targets allow-listed hosts only (first play asserts it against `tests/attack-scenarios/allowlist.yml`).
- Secrets come from the environment (`lookup('env', ...)`), never from files in Git; no `ansible-vault` files.
- `ansible-lint` (profile **production**) must pass: CI runs it, locally `~/.venvs/pfa-ansible/bin/ansible-lint infra/ansible`.
