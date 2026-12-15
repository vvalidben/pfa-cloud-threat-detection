# infra/ansible/

Configuration of the Hyper-V VMs. **Run from WSL2 only**: Ansible does not run on a Windows control node.

```bash
# in WSL, from the repository root
python3 -m venv .venv-wsl && . .venv-wsl/bin/activate
pip install -r requirements-ansible.txt
```

## Planned layout
```
inventory/hosts.yml        static lab inventory (IPs from docs/architecture.md §4.2; not secret)
inventory/local*.yml       personal overrides: git-ignored
playbooks/site.yml         entry point
roles/common               users, sshd, chrony (UTC), auditd, packages
roles/wazuh_agent          enrollment + agent.conf (LS-01..LS-03, local files)
roles/suricata             vm-web sensor (LS-05)
roles/k3s                  k3s single node + audit policy (LS-06)
roles/weaknesses           deliberate weaknesses V-01, V-02, V-03, isolated in one role
```

## Rules
- Secrets are read from the environment (`lookup('env', 'WAZUH_ENROLLMENT_PASSWORD')`), loaded from `.env`; no `ansible-vault` files in Git.
- Deliberate weaknesses exist **only** in `roles/weaknesses`, each tagged with its V-xx ID, so they are easy to audit and to remove.
- `ansible-lint` must pass (CI runs it once YAML files exist here).
