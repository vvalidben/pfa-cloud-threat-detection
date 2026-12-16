# Security Controls

> **Sprint 1 deliverable.** Version 1.0, 2026-12-15. Status: **for review**.
> This document has two parts:
> 1. The **controls that protect the platform and the students**. These must be strong.
> 2. The **controls deliberately absent from the lab targets** (§4). Their absence makes the attack scenarios possible, and they are documented as recommendations for a production environment.
>
> Threat references: [threat-model.md](threat-model.md) (TM-xx, TP-xx). Architecture references: [architecture.md](architecture.md) (Z, TB, C-xx, V-xx).

**Columns.**
- **Type:** P = preventive, D = detective, C = corrective, G = governance.
- **CSF:** NIST CSF 2.0 function (GV Govern, ID Identify, PR Protect, DE Detect, RS Respond, RC Recover).
- **CIS:** CIS Controls v8 top-level control number.
- **Applies to:** Plat = platform (Z0/Z2/Z3), Lab = targets (Z1), AWS = optional track.

---

## 1. Control catalogue

### 1.1 Governance and cost

| ID | Control | Type | CSF | CIS | Applies to | Implementation | Verification | Mitigates | Sprint |
|---|---|---|---|---|---|---|---|---|---|
| SC-01 | Rules of engagement + target allow-list enforced by every attack script | G/P | GV | 17 | Lab, AWS | `docs/rules-of-engagement.md`; `tests/attack-scenarios/allowlist.yml` checked at script start | Script refuses a non-listed target (unit test) | R05, TP-13 | S0 ✔, S5 |
| SC-02 | Platform/target separation and a register of deliberate weaknesses | G | GV | 4 | Plat, Lab | V-01..V-08 in architecture §3.3; nothing deliberately weak in Z0/Z2/Z3 | Review at each gate | all TP | S1 ✔ |
| SC-03 | Cost guardrails | P/D | GV | — | AWS | Free plan only; Budgets alarm USD 1; per-session `terraform destroy`; tags on all resources | Billing console check after every session | TP-15, R02 | S2+ |

### 1.2 Identity and access

| ID | Control | Type | CSF | CIS | Applies to | Implementation | Verification | Mitigates | Sprint |
|---|---|---|---|---|---|---|---|---|---|
| SC-10 | Key-only SSH for operators; root login disabled | P | PR | 5, 6 | Plat, Lab (except V-01 account) | Ansible `sshd_config` per host; `ops` ed25519 keys | `sshd -T` check in Ansible; Lynis/SCA | TM-02 | S2 |
| SC-11 | Break-glass credentials kept offline, never used daily | P | PR | 5 | Plat, Lab | `.env` (git-ignored), named personal accounts for daily use | Review; DET on break-glass use (optional) | TP-12 | S2 |
| SC-12 | One least-privilege identity per integration | P | PR | 6 | Plat | Service identities of architecture §5.3 | RBAC review; negative tests (e.g. `soar-responder` cannot read secrets) | TP-10, TP-12, TM-01 | S2-S6 |
| SC-13 | Short-lived credentials | P | PR | 5, 6 | Plat, AWS | K8s bound tokens ≤ 24 h; AWS `assume-role` 1 h with MFA; per-session IAM keys created/destroyed by Terraform | Token expiry check; IAM credential report | TP-12, TP-15, TM-02 | S2, S6 |
| SC-14 | MFA for human admin access to n8n and AWS | P | PR | 6 | Plat, AWS | n8n 2FA; AWS MFA on operator users and the role trust policy | Login test | TM-01, TP-15 | S2+ |
| SC-15 | Namespace-scoped Kubernetes RBAC; no SA token automount for apps | P | PR | 6 | Lab (except V-03) | Terraform RBAC objects; `automountServiceAccountToken: false` | `kubectl auth can-i` matrix test in CI | TM-01, TM-02 | S2 |
| SC-16 | AWS permission boundary + one region | P | PR | 6 | AWS | `PfaLabBoundary` (architecture §5.7) on every role/user | IAM policy simulator; denied `ec2:RunInstances` test | TP-15, TM-01 | S2+ |

### 1.2b Infrastructure automation identities (Sprint 3)

| ID | Control | Type | CSF | CIS | Applies to | Implementation | Verification | Mitigates | Sprint |
|---|---|---|---|---|---|---|---|---|---|
| SC-17 | No remote Hyper-V management channel: Terraform drives Hyper-V only from the operator's elevated terminal (DEC-015) | P | PR | 5, 6, 12 | Plat | `terraform_data` + `local-exec` → `Set-LabVm.ps1` / `Set-LabHostNetwork.ps1`; legacy WinRM listener, certificate and `pfa-hyperv` user removed by `Bootstrap-Lab.ps1` | `winrm enumerate winrm/config/listener` lists no listener; `Get-LocalUser pfa-hyperv` fails; WinRM service Manual/Stopped | TP-16, R23 | S3 |

### 1.3 Secrets

| ID | Control | Type | CSF | CIS | Applies to | Implementation | Verification | Mitigates | Sprint |
|---|---|---|---|---|---|---|---|---|---|
| SC-20 | No secrets in Git | P/D | PR | 3, 16 | Repo | `.gitignore`; gitleaks pre-commit + CI on full history | CI green; quarterly full-history scan | TP-07, R04 | S0 ✔ |
| SC-21 | Lab credentials generated at deploy time and valid only in the lab | P | PR | 5 | Lab | Terraform `random_password` → local `.env`; rotated every rebuild | Rebuild produces new values | TP-07 | S2 |
| SC-22 | Secret values never logged | P | PR | 3, 8 | Lab | K8s audit policy `Metadata` for secrets/configmaps; MinIO audit has no secret keys | Grep audit logs for known test secrets (must be absent) | TP-07 | S2 |

### 1.4 Network

| ID | Control | Type | CSF | CIS | Applies to | Implementation | Verification | Mitigates | Sprint |
|---|---|---|---|---|---|---|---|---|---|
| SC-30 | Hypervisor separation: untrusted on Hyper-V, trusted on Docker Desktop | P | PR | 12 | Plat, Lab | DEC-013; no lab workload in Docker | Inventory review | TP-02, TP-13, TM-05 | S1 ✔ (design) |
| SC-31 | UIs bound to loopback only | P | PR | 12 | Plat | Compose `127.0.0.1:` publishing for 8443/5678/9000 | `netstat` + scan from another LAN device (no open ports) | TP-08 | S2 |
| SC-32 | Host firewall scopes agent ports to agent IPs | P | PR | 4, 12 | Plat | Windows Firewall rules: 1514/1515 inbound only from .10/.20/.30 on vEthernet pfa-lab **+ the same scope on the WSL VM's Hyper-V firewall** (`PFA-Lab-WSL-agents`, DEC-016); UI/APIs on 127.0.0.1 only | ✅ 2026-12-16: from vm-bastion only 1514/1515 open, 9200/8443/55000 closed; attacker test when vm-attacker runs (F11) | TP-01, TP-11 | S5 ✅ |
| SC-33 | No Internet egress from the lab in run mode | P | PR | 12, 13 | Lab | NetNat removed in run mode; `make run-mode` / `make build-mode` scripts | `curl` from a lab VM fails in run mode | R05, R06, TM-06 | S2 |
| SC-34 | Kubernetes NetworkPolicies | P | PR | 12 | Lab | Default-deny egress in `shop`; Fluent Bit 8888 reachable from MinIO only; K8s API exposure limited to the lab segment | Policy tests (netshoot pod) | TM-02, TM-06, TP-04 | S2 |
| SC-35 | Encryption in transit between platform components | P | PR | 3 | Plat | Private deployment CA (`config/siem/.runtime/certs`, git-ignored); TLS 1.2+ AEAD on the indexer; dashboard → indexer `full` verification; manager API serves the CA certificate; scripts verify chain **and hostname**; agent channel AES | ✅ 2026-12-16: TLS 1.1 refused, wrong hostname refused, `openssl verify` OK | TP-01, TP-07 | S5 ✅ |

### 1.5 Platform hardening and supply chain

| ID | Control | Type | CSF | CIS | Applies to | Implementation | Verification | Mitigates | Sprint |
|---|---|---|---|---|---|---|---|---|---|
| SC-40 | Default credentials rotated; personal and read-only accounts | P | PR | 4, 5 | Plat | Wazuh: every default password replaced from `.env` (bcrypt hashes), demo users not created, read-only `pfa-viewer` (`readall_and_monitor`); TheHive/n8n in the response sprint | ✅ 2026-12-16 (Wazuh): defaults and demo users → 401, viewer write → 403 | TP-08, TP-12 | S5 ✅ (Wazuh) |
| SC-41 | Pinned versions and image digests from official sources | P | ID/PR | 2, 7 | Plat, Lab | `docs/versions.md`; `image@sha256:`; MinIO exception documented (AL-10) | CI check that no `:latest` tags exist | TP-14 | S2 |
| SC-42 | Containers least privilege where supported | P | PR | 4 | Plat | Non-root users, read-only config mounts, no Docker socket mounts | Compose review | TP-12 | S2 |
| SC-44 | Guest firewall default-deny per VM ("security groups" as code) | P | PR | 4, 12 | Lab | ufw rules rendered by Terraform from `vms[*].ingress`; outbound to the host limited to Wazuh ports; attacker cut off from the host | `terraform output security_groups`; `ufw status` on each VM | TM-02, TM-04, TP-01 | S3 |
| SC-43 | Pod Security Admission levels per namespace | P | PR | 4 | Lab (except V-04) | `restricted` for `soar`; `baseline` for `shop`, `data`, `storage`, `security` | Privileged pod rejected in `shop` (test) | TM-05 | S2 |

### 1.6 Logging and monitoring integrity

| ID | Control | Type | CSF | CIS | Applies to | Implementation | Verification | Mitigates | Sprint |
|---|---|---|---|---|---|---|---|---|---|
| SC-50 | Authenticated, encrypted agent channel with enrollment password | P | PR/DE | 8 | Plat, Lab | Wazuh authd `use_password yes` (`authd.pass` 640 root:wazuh, from `.env`); per-agent keys; agent channel AES | ✅ 3 agents enrolled with the password; enrollment without password: to test with the attacker VM | TP-01, TP-04 | S5 ✅ |
| SC-51 | Control-plane audit collected outside the monitored platform | P/D | DE | 8 | Lab | K8s audit log read by the **host** agent on vm-k3s, not by in-cluster tooling | Delete Fluent Bit → audit events still arrive | TP-03, TM-07 | S2 |
| SC-52 | Source heartbeat and agent-disconnect alerting | D | DE | 8 | Plat | DET-21 (n8n, response sprint); built-in rules 504/506 with `agents_disconnection_time` 2 min; `scripts/siem.py health` (agents, drops, per-source freshness) | ✅ 2026-12-16: agent stopped → rule 506 in 13 s; agent silenced → rule 504 in 166 s | TP-03, TM-07 | S5 ✅ (n8n part later) |
| SC-53 | FIM on monitoring configuration | D | DE | 8 | Lab | syscheck on `/var/ossec/etc`, Falco and Fluent Bit config, K8s audit policy, `/var/log/pfa` permissions | Edit a config → alert | TP-03, TP-05 | S3 |
| SC-54 | Retention and disk-space management | P/D | PR | 8 | Plat | ISM `pfa-retention-7d` (alerts, monitoring, indexer audit) and `-3d` (archives); manager files pruned at 7 d; disk watermarks 90/95/97 %; `health` warns at 85 % | ✅ ISM attached to every index (explain API) | TP-10, R14 | S5 ✅ |
| SC-55 | Time synchronisation in UTC | P | PR | 8 | Plat, Lab | NTP (systemd-timesyncd) + Hyper-V time sync; `Etc/UTC` on VMs, `TZ=UTC` in containers, UTC in the dashboard ([log-schema.md](log-schema.md)) | ✅ 2026-12-16: VMs and host agree to the second; source → SIEM ≤ 2 s | Evidence quality, MTTD | S5 ✅ |

### 1.7 Detection and response

| ID | Control | Type | CSF | CIS | Applies to | Implementation | Verification | Mitigates | Sprint |
|---|---|---|---|---|---|---|---|---|---|
| SC-60 | Detection-as-code with tests and review | P/D | DE | 8, 16 | Plat | `detections/` metadata + rules, `tests/detections/DET-xx/` + CI (sigma check, XML lint, wazuh-logtest) + PR review | CI green; every DET has a positive and a negative test | TP-05 | S3 |
| SC-61 | TI privacy: only public IOCs sent to third parties | P | PR | 3 | Plat | Integration filters RFC 1918 / lab ranges | Unit test with private IP → no external call | TP-09 | S4 |
| SC-62 | Containment allow-list, kill-switch and rate limit | P | RS | 17 | Plat | n8n guard node; `CONTAINMENT_ENABLED`; one action per target per 10 min | Out-of-scope target rejected (test); dry-run mode test | TP-10, TP-11, TP-12 | S6 |
| SC-63 | Response audit trail | D | RS | 8, 17 | Plat | TheHive case log + n8n execution history + Wazuh API audit log | Every containment appears in its case | TP-06 | S6 |
| SC-64 | Active-response whitelist | P | RS | 17 | Plat, Lab | Wazuh `<white_list>`: 10.10.10.1, platform ranges | Spoofed brute force from the host IP → no block | TP-11 | S6 |
| SC-65 | Alert re-verification before containment | P | RS | 17 | Plat | n8n queries the indexer for the alert ID received on the webhook before acting | Forged webhook → no action (test) | TP-02 | S6 |
| SC-66 | Evidence capture before containment | C | RS | 17 | Plat | Playbook step: save pod spec, recent logs and key metadata to the case | Case contains evidence attachments | AL-12 | S6 |

### 1.8 Resilience and secure development

| ID | Control | Type | CSF | CIS | Applies to | Implementation | Verification | Mitigates | Sprint |
|---|---|---|---|---|---|---|---|---|---|
| SC-70 | Rebuild from code; VM checkpoints before campaigns | C | RC | 11 | Plat, Lab | IaC (architecture §10); Hyper-V checkpoints | Fresh-clone rebuild ≤ 45 min (G1) | R06, R12 | S2 |
| SC-71 | Configuration exported to Git (dashboards, workflows, rules) | C | RC | 11 | Plat | Export scripts | Restore test once before S7 | R12 | S4-S6 |
| SC-72 | Backup demo video | C | RC | — | Delivery | Recorded ≥ 1 week before the defence | File exists | R12 | S7 |
| SC-80 | Peer review on every change; protected `main` branch | P | GV | 16 | Repo | PR template; branch protection on GitHub | Repo settings | TP-05 | S0 ✔ (template) |
| SC-81 | CI validation of IaC and docs | P/D | PR | 16 | Repo | terraform validate, ansible-lint, yamllint, sigma check, `sync_diagrams.py --check`, CSV checks | CI green | TP-05 | S1 ✔ (docs), S2 |

---

## 2. Coverage summary by threat

| Threat | Preventive | Detective | Corrective / response |
|---|---|---|---|
| TM-01 IAM compromise | SC-10, 12, 13, 14, 15, 16 | DET-02, 03, 04, 07, 15, A2, A3 | PB-01, PB-02 |
| TM-02 Credential theft | SC-10, 13, 14, 15, 20, 21, 34 | DET-01, 02, 04, 08, 14, 20, A6 | PB-01, PB-02 |
| TM-03 Public storage exposure | SC-12, 16; private-by-default buckets | DET-12, A4, CSPM (LS-13) | PB-01 |
| TM-04 Suspicious API activity | SC-15, 34 | DET-05, 14, 17, 18, 19, A5 | PB-01, triage |
| TM-05 Resource hijacking | SC-30, 33, 34, 43 | DET-06, 09, 10, 11 | PB-03 |
| TM-06 Data exfiltration | SC-12, 33, 34 | DET-12, 13, 14, 20, A4 | PB-01 |
| TM-07 Logging manipulation | SC-50, 51 | SC-52, 53; DET-16, 21, A1 | PB-04 (opt.), SC-70 |
| TP-01..TP-15 (platform) | see the "Mitigates" column | | |

---

## 3. Mapping to the NIST CSF 2.0 functions

| Function | Controls |
|---|---|
| GV Govern | SC-01, SC-02, SC-03, SC-80 |
| ID Identify | SC-41 (asset and version inventory); architecture component catalogue; CSPM (LS-13) |
| PR Protect | SC-10..16, SC-20..22, SC-30..35, SC-40..43, SC-50, SC-54, SC-55, SC-61 |
| DE Detect | SC-51..53, SC-60; DET-01..21, DET-A1..A6 |
| RS Respond | SC-62..66; PB-01..PB-04 |
| RC Recover | SC-70..72 |

This links directly to NIST SP 800-61 Rev. 3, which frames incident response through the CSF 2.0 functions (see the state of the art §9).

---

## 4. Controls deliberately absent from the lab targets

Each row says what production *should* do. These rows become the "recommendations" section of the attack test report.

| Weakness | Missing control (production recommendation) | Would prevent | Still detected by |
|---|---|---|---|
| V-01 SSH password auth + weak password | SC-10 key-only SSH, MFA, fail2ban/lockout | TM-02 initial access | DET-01, DET-02 |
| V-02 NOPASSWD sudo | Least-privilege sudo, PAM controls | TM-01 persistence | DET-03, DET-04 |
| V-03 Over-privileged `ci-runner` + kubeconfig on bastion | SC-15 scoped RBAC; workload identity; no kubeconfig on shared hosts | TM-01, TM-02, TM-04 | DET-04, 05, 07, 08, 19 |
| V-04 PSA privileged in `ci` | SC-43 `restricted`/`baseline` PSA; admission policies (Kyverno/Gatekeeper) | TM-05 | DET-06, 09, 10, 11 |
| V-05 Key in a ConfigMap | SC-20/21 secret management (K8s Secrets + encryption at rest, external vault) | TM-02 | DET-08, DET-14 |
| V-06 `dev-alice` `s3:*` + PutBucketPolicy | SC-12 least privilege; block-public-access guardrail | TM-03, TM-06 | DET-12, 13, 15 |
| V-07 Weak DB password + NodePort exposure | Strong auth, network policy, no external exposure | TM-02, TM-06 | DET-20 |
| V-08 Monitoring deletable by cluster-admin | Admission policy protecting `monitoring`; out-of-cluster collection (SC-51) | TM-07 | DET-16, DET-21 |

The CSPM scan (Prowler/kube-bench) should report each of these as a finding. That gives the report a direct **prevention (posture) vs detection (runtime)** comparison.
