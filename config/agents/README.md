# config/agents/

Wazuh agent configuration (Sprint 5). Collection pipeline: [docs/log-ingestion.md](../../docs/log-ingestion.md).

```
ossec.conf.j2              agent base config, rendered by infra/ansible/roles/wazuh_agent:
                           manager 10.10.10.1, password enrollment, buffer, FIM/SCA/inventory
groups/lab-linux/agent.conf   every lab VM: auth.log, syslog, auditd, ufw.log, dpkg.log
groups/web-sensor/agent.conf  vm-web: Suricata eve.json
groups/k3s-node/agent.conf    vm-k3s: Kubernetes API audit log (+ labels pfa.source, cloud.*)
```

- **Group files are mounted into the manager** (`config/siem/docker-compose.yml`), which pushes them to the agents of each group (`merged.mg`). To change what is collected, edit a group file and run `python scripts/siem.py bootstrap`. Agents pick up the change without a redeploy.
- **Group membership comes from the Ansible inventory groups:** `lab-linux` everywhere, plus `web-sensor` (web_sensor) or `k3s-node` (k3s_node).
- **A new source** also needs a `pfa_lsNN` group in an ingestion rule (`config/siem/wazuh/rules/`), so that the freshness check covers it, and a row in [docs/log-schema.md](../../docs/log-schema.md).
- **Never on the attacker VM.**
