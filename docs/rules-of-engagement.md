# Rules of Engagement (RoE): Attack Simulation

> **Applies to:** every offensive action in this PFA (Phase 4 / Sprint 5, and every purple-team test in S3-S6).
> **Status:** v1.0, 2026-12-15. Both binôme partners sign §9 before the first attack. Shared with the supervisor at G0.
> **Basis:** PFA Phase 4: *"les attaques sont réalisées uniquement dans le laboratoire de l'étudiant, jamais sur un compte ou un système tiers."* (PH4-05)

## 1. Purpose
These rules make sure attack simulations are **legal, contained, reproducible and harmless**, and that every test produces evidence for the attack test report (DEL-06).

## 2. Authorised targets (allow-list)

Only resources **created by this repository's IaC** and owned by a binôme partner:

| Target | Identifier (filled in S1) | Owner |
|---|---|---|
| Hyper-V VMs | `vm-bastion` 10.10.10.10, `vm-web` 10.10.10.20, `vm-k3s` 10.10.10.30 (switch `pfa-lab`) | Partner B |
| k3s cluster | k3s on `vm-k3s`: namespaces `shop`, `ci`, `data`, `storage` (never `monitoring`/`soar` except in the logging-manipulation scenario) | Partner B |
| Object store | MinIO in ns `storage` (NodePort 30900) and its buckets/users | Partner B |
| Database | PostgreSQL in ns `data` (NodePort 30432) | Partner B |
| Lab networks | 10.10.10.0/24 except 10.10.10.1 (host) and 10.10.10.66 (attacker); pod/service CIDRs 10.42.0.0/16, 10.43.0.0/16 | Partner B |
| *Optional AWS track* | Only the dedicated lab AWS account (account ID recorded privately, not in Git), only after the explicit "go" (DEC-001) | Student |

**Every attack script must refuse to run** if its target is not in the allow-list file (`tests/attack-scenarios/allowlist.yml`, created in S1).

## 3. Explicitly forbidden

1. Any action against an IP, domain, account or service **not in §2**. This includes the university network, home routers, other students' labs, and public services. flAWS.cloud and similar public CTFs may only be used **within their own published rules**, never as targets for our tooling.
2. Running attack tools **on the Windows host OS**. Tools run only inside lab VMs or WSL.
3. **Real cryptocurrency mining**, real malware, ransomware or destructive payloads. The cryptominer scenario uses a **simulator**: a miner-like process name, bounded CPU load, DNS lookups of known pool domains resolved to a sinkhole, and no connection to a real pool.
4. Disabling Windows Defender or the host firewall globally.
5. On the optional AWS track: creating compute (EC2, Lambda beyond trivial tests, EKS), running Stratus techniques that create billable resources, using root credentials, or leaving resources after a session.
6. Denial-of-service or load tests beyond what a scenario strictly needs.
7. Exfiltrating data to anywhere outside the lab. "Exfiltration" scenarios move data **between lab components only**.
8. Using real personal data. Lab data is synthetic.

## 4. Approved tooling

| Tool | Use | Where it runs |
|---|---|---|
| Stratus Red Team | K8s techniques (and AWS techniques that create no compute, on the optional track) | WSL / attacker VM |
| Atomic Red Team | Linux techniques on lab VMs | Target VM (as the test) |
| Hydra | SSH brute force against `vm-bastion` only | WSL / attacker container |
| Nmap | Scans of lab CIDRs only | WSL / attacker container |
| kubectl / custom scripts | K8s abuse (exec, privileged pod, RBAC, secrets) | WSL |
| `tests/attack-simulations/attacker.py` (in-repo, stdlib: ssh, Kubernetes REST, MinIO SigV4) | Sprint 10 campaign; refuses any step outside `allowlist.yml` | WSL |
| mc (MinIO client) / aws CLI | Key abuse, bucket policy changes, mass download inside the lab | WSL |
| Miner simulator (in-repo script) | Resource-hijacking scenario | Pod in the lab cluster |
| *Optional:* Pacu, Caldera, Metasploit | Only if added to this table by a decision-log entry | Attacker VM |

Adding a tool requires a pull request to this table, reviewed by the other partner.

## 5. Containment of the lab

- Vulnerable workloads sit on **internal-only** networks (Hyper-V internal switch `pfa-lab`; NetNat disabled in run mode). Egress from target workloads is **denied by default** (K8s NetworkPolicy, host firewall), with exceptions only for package mirrors during the build.
- The SIEM can reach the targets, but the targets cannot reach the internet.
- Snapshots or rebuild-from-code before and after each campaign.
- Credentials created for attacks (test users, weak passwords, test keys) exist **only in the lab** and are never reused anywhere else.

## 6. Procedure for every test

1. **Announce**: open or update the scenario file `tests/attack-scenarios/<id>.md` (target, technique, expected alert).
2. **Check**: the allow-list check passes; no other partner is mid-demo.
3. **Execute** and record start/end timestamps (UTC). Timestamps are needed to compute MTTD.
4. **Observe**: record the alert(s) raised, rule ID, and delay.
5. **Clean up**: Stratus `cleanup`, delete test resources, and on the AWS track `terraform destroy` plus a billing check.
6. **Record** the result in the scenario file (feeds DEL-06).

## 7. Stop conditions

Stop immediately, clean up, and write it down if:
- any traffic or API call reaches something outside §2 (Suricata/firewall/egress logs);
- an unexpected cost appears on the AWS track;
- the host shows signs of compromise or Defender alerts on the host;
- a real secret (not a lab secret) is exposed.

Then inform the other partner and, if the issue goes beyond the lab, the supervisor.

## 8. Data handling
Logs, captures and datasets stay local or in the private repository (only small, sanitised test samples are committed). Public datasets (e.g. CloudTrail datasets) are used under their licences and cited in the report.

## 9. Acknowledgement

| Partner | Name | Date | Signature |
|---|---|---|---|
| A | | | |
| B | | | |
