# Development Roadmap

> **Status**: PROPOSED (Sprint 0), 2026-12-15
> **Assumptions**: ~16 weeks, 8 sprints of 2 weeks, **binôme** (A1, A2 in [project-scope.md](project-scope.md)). Week numbers are relative. Calendar dates are set once the defence date and holidays are known.
> **Alignment**: follows PFA §6 phases 0-6. Phases 3 and 4 are interleaved as purple-team loops, as recommended in PFA §10 ("une source de logs, une règle, une alerte, puis on élargit").

## 0. Sprint log (as executed)

| Sprint | Content | Status |
|---|---|---|
| S0 | Scoping: requirements, scope, decision matrix, risks, roadmap, state of the art, cahier des charges, RoE | ✅ 2026-12-15 |
| S1 | Architecture design: architecture, threat model, controls, log-source matrix, diagrams (DEC-013) | ✅ 2026-12-15 |
| S2 | Repository foundation: structure, credential protection, dev dependencies, validation scripts, CI static checks, prerequisites, workflow | ✅ 2026-12-15 |
| S3 | Cloud infrastructure as code: Terraform roots `lab` (Hyper-V network + 4 VMs), `k8s-baseline` (RBAC, PSA, NetworkPolicies), `aws` (optional, compute-free); fmt/validate/plan done, **not applied** (DEC-014) | ✅ 2026-12-15 |
| S4 | Cloud logging and audit: K8s audit policy + k3s role, auditd/journald/retention, Suricata flows, ufw block logs, CloudTrail advanced selectors + optional data events, S3 access logs, probe identities, `verify-cloud-logging.py`. Lab applied (DEC-015) and configured by Ansible 2026-12-16: `envs/k8s-baseline` applied (34). **Local lab logging VERIFIED** (23 PASS: Linux, network, K8s API audit); AWS not activated | ✅ 2026-12-15 (config), ✅ 2026-12-16 (local verified) |
| S5 | SIEM deployment: Wazuh 4.14.11 single node on Docker Desktop (hardened compose, private CA + TLS everywhere, generated credentials, read-only viewer), 3 agents (offline install, password enrollment, groups), ingestion rules, ISM retention, ingestion health (`siem.py health`, rules 504/506), WSL Hyper-V firewall rule (DEC-016, approved apply). **Ingestion VERIFIED** (31 PASS: every generated event searchable in the SIEM, incl. K8s API audit = cloud audit) | ✅ 2026-12-16 |
| S5+ | Follow-ups: least-privilege manager writer `pfa-ingest` (R25 closed), vulnerability detection on (12 892 findings), **real CloudTrail events VERIFIED** via the flaws.cloud replay (LS-15), WSL cap + ordered start script. **Workloads deployed 2026-12-20** (MinIO, PostgreSQL, shop apps, Falco, Fluent Bit, legacy Nginx; DEC-017): LS-04/07/09/10/11 **VERIFIED in the SIEM** (24 PASS); lab back in run mode | ✅ 2026-12-20 |
| S6 | Security dashboards: 8 SOC dashboards (cloud, security events, IAM, authentication, storage, network, threat detection, SIEM health) generated from live fields only (`scripts/dashboards.py`), 11 saved searches, filter bars (identity/resource/node) + time; exported (`config/dashboards/`); rendered as `pfa-viewer` 8/8, 88 panels, 0 errors. Data quality: tuning (-95 % noise), ufw decoder, IAM/storage/network visibility rules. 7 alert monitors + Mailpit e-mail channel: **delivery VERIFIED** (end-to-end 121 s). Disk-full incident fixed (Docker disk 141 -> 55 GB) | ✅ 2026-12-21 |
| S7 | Detection engineering: framework (metadata schema, Sigma spec + Wazuh implementation, generated catalogue and ATT&CK coverage, validator guards, test runner). 5 detections **validated** (DET-01 failed authentication, DET-07 privilege escalation, DET-12 public storage, DET-15 suspicious IAM, DET-16 audit logging tampering): 29 alerting rules over K8s audit, MinIO audit, sudo/sshd and CloudTrail (real flaws.cloud records); logtest **57/57**, live **41/41** (alerts required in the index, benign scenarios silent); detection monitor e-mail delivered. 11 engine/data findings fixed (rule-id collision, rule load order, negated fields, dead group correlations, AWS event list, mapping conflict, ATT&CK v20) | ✅ 2026-12-21 |
| S8 | Advanced detection rules: 10 new detections (DET-19 enumeration, DET-03 privileged identity, DET-13 object storage, DET-22 outbound, DET-06 resource creation, DET-23 Linux process, DET-21 monitoring agent, DET-24 firewall/security group, DET-09 container runtime, DET-14 access patterns): **15 detections, 78 alerting rules**. Five-stage lifecycle (documented, implemented, deployed, tested, verified) proven per detection in `reports/detection-test-results.csv`; regression logtest 152/152; false-positive replay of real lab telemetry; coverage matrix. All 15 **verified** live (2026-12-21, after the lab VMs were restored). Disk-full incident fixed; vulnerability detection stays disabled on this host (feed update outgrows the disk) | ✅ 2026-12-21 |
| S9 | Threat intelligence: AbuseIPDB chosen over MISP/OTX (DEC-018) and integrated as a Wazuh custom integration (`config/threat-intel/`): public IPs of alerts >= level 7 only, field allow-list, 24 h SQLite cache, daily budget, HTTP 429 / quota pauses, failures isolated from detection, no automatic block. LS-16 rules 100170-100173 + **DET-18** (16 detections). Offline tests 53/53, DET-18 logtest 9/9 (regression 163/163), pipeline end to end **11/11** with a local fixture provider. **Live verified** with a free key: 4 real lookups, DET-18 fired on real malicious IPs and reached both e-mail monitors (declared live cases 2/2) | ✅ 2026-12-21 |
| S10 | Attack simulation and evaluation: six safe scenarios (failed SSH, IAM enumeration, privilege modification, storage policy, suspicious processes, disposable logging impairment) run from WSL against the allow-listed lab only (`tests/attack-simulations/`); **detection rate 20/20**, median delay **1.16 s** (event timestamp to alert, clocks within 5 ms), **0 false positives** on 9 benign tests, every cleanup verified. Plan, per-test CSV and performance report in `reports/` | ✅ 2026-12-22 |
| S11 | Incident response automation: lightweight SOAR (`pfa-soar`, DEC-019) with 3 playbooks (PB-01 suspicious IAM, PB-02 public storage, PB-03 compromised VM): enrichment, investigation, case, e-mail, **one-time approval gate**, action, verification, rollback, hash-chained audit; least-privilege identities (indexer reader, Wazuh API on 002/003, MinIO `soar-responder` via Terraform, isolation script via Ansible). Offline 32/32 (synthetic alerts), **live 32/32** | ✅ 2026-12-22 |
| next | Live verification of the 10 Sprint 8 detections when the lab network is back; vhdx compaction (administrator); attack validation (purple team); response playbooks |

The plan in §1-§2 keeps its content and order; the sprints are numbered as they are actually run.

## 1. Overview

```mermaid
gantt
  dateFormat  YYYY-MM-DD
  axisFormat  W%W
  title PFA roadmap (relative weeks, indicative start 2026-12-14)
  section Phase 0
  S0 Scoping & state of the art        :s0, 2026-12-14, 14d
  G0 Scope + stack validated           :milestone, g0, after s0, 0d
  section Phase 1
  S1 Lab as code + spikes              :s1, after s0, 14d
  G1 Lab reproducible                  :milestone, g1, after s1, 0d
  section Phase 2
  S2 Collection & centralisation       :s2, after s1, 14d
  G2 All sources ingesting             :milestone, g2, after s2, 0d
  section Phases 3-4 (purple loops)
  S3 Detection I (8 rules)             :s3, after s2, 14d
  S4 Detection II (15+ rules, TI)      :s4, after s3, 14d
  G3 ≥15 rules + ATT&CK matrix          :milestone, g3, after s4, 0d
  S5 Attack campaign & report          :s5, after s4, 14d
  G4 Attack report                     :milestone, g4, after s5, 0d
  section Phase 5
  S6 Response & SOAR (3 playbooks)     :s6, after s5, 14d
  G5 E2E demo                          :milestone, g5, after s6, 0d
  section Phase 6
  S7 Report, video, defence prep       :s7, after s6, 14d
```

| Sprint | Weeks | PFA phase | Sprint goal (one sentence) | Gate | Main deliverables |
|---|---|---|---|---|---|
| S0 | 1-2 | 0 | Scope, stack and plan approved; state of the art written | **G0** | DEL-01, Sprint 0 docs, Git repo |
| S1 | 3-4 | 1 | The lab is created and destroyed from code; feasibility spikes resolved | **G1** | DEL-03 (lab part), DEL-02 draft |
| S2 | 5-6 | 2 | Every lab source sends parsed events to Wazuh; health dashboard is green | **G2** | DEL-04 (collection), log-source catalogue |
| S3 | 7-8 | 3+4 | First 8 rules, each proven by its own attack procedure | — | Rules 1-8 + tests |
| S4 | 9-10 | 3+4 | ≥ 15 rules, TI enrichment, correlation, ATT&CK coverage matrix | **G3** | DEL-05, ATT&CK layer |
| S5 | 11-12 | 4 | Full attack campaign on the 6 PFA scenarios, with metrics | **G4** | DEL-06 |
| S6 | 13-14 | 5 | 3 playbooks run attack → alert → ticket → action automatically | **G5** | DEL-07, demo runbook |
| S7 | 15-16 | 6 | Report, backup video, defence rehearsals | Defence | DEL-08 |

A **1-week buffer** is built in: S7 holds about one week of slack. If a gate is missed by more than 3 days, the COULD items are cut first (see §4).

## 2. Sprint details

### S0: Scoping and getting started (weeks 1-2)
**Tasks**
- [x] Extract requirements and traceability matrix · scope · decision matrix · risks · roadmap · decision log (*this package*)
- [x] Student approval of the stack (2026-12-15) · [ ] supervisor validation (weekly meeting)
- [x] Local repo skeleton: README, `.gitignore`, `.gitattributes`, pre-commit config (gitleaks), CI workflow, PR template, `docs/meetings/` template
- [ ] Create the private GitHub remote + branch protection (by the students), first commit, `pre-commit install`
- [x] State of the art draft v0.1 (FR): partners to review and complete
- [x] Cahier des charges draft v0.1 (FR)
- [x] Rules of engagement v1.0: partners to sign
- [x] Team (binôme), AWS eligibility (probably eligible; no sign-up), language
- [ ] Defence date; second machine: owner (partner?) and specs

**Exit criteria (G0):** supervisor has validated the scope + stack; repo exists with no secrets; backlog created for S1.

### S1: Lab environment as code (weeks 3-4)
**Tasks**
- ✅ **S1a: Architecture design** (architecture.md, threat-model.md, security-controls.md, log-source-matrix.csv, diagrams/). Design change DEC-013: k3s moves into its own Hyper-V VM.
- **S1b: Lab as code (starts only on the student's explicit go):**
- Install the toolchain (D2): Terraform, Ansible (WSL2), Helm, kubectl; pin versions in `docs/versions.md`
- **Spikes SP-2 (revised), SP-3, SP-4, SP-5** (day 1-2, time-boxed); apply fallbacks before building further (SP-1 closed by DEC-013)
- PowerShell: Hyper-V switch `pfa-lab`, NetNat, firewall rules (build/run mode)
- Terraform (`envs/lab`): `vm-bastion`, `vm-web`, `vm-k3s`, `vm-attacker` with cloud-init (static IPs, architecture §4.2): ✅ code + plan in Sprint 3
- Ansible: k3s install with audit policy; Terraform: namespaces, RBAC, PSA, NetworkPolicies, workloads, MinIO (users, policies, buckets, audit webhook), PostgreSQL, Falco, Fluent Bit
- Ansible: base hardening of management access + **documented intentional weaknesses** for the target
- Network diagram + architecture dossier v1 (DEL-02 draft)
- Threat model per asset (OBJ-01)
- No AWS work in S1 (DEC-001 amendment).

**Exit criteria (G1):** `make up` / `make down` (or an equivalent script) rebuilds the lab from a clean clone in ≤ 45 min; RAM peak measured; spike outcomes recorded in the decision log.

### S2: Log collection and centralisation (weeks 5-6)
**Tasks**
- Wazuh single node (Docker Compose, pinned version, rotated default credentials, indexer heap 1 GB, ISM retention)
- Wazuh agents on the 3 lab VMs (Ansible role); vm-k3s agent reads the K8s audit log and `/var/log/pfa/*.json`
- Sources: auth/syslog, Nginx, PostgreSQL, **K8s audit log**, **MinIO audit**, Falco (Helm → JSON), Suricata EVE
- Custom decoders (MinIO audit, app), validated with `wazuh-logtest`
- Inventory/health dashboard (agents, last event per source, EPS)
- Log-source catalogue mapping each source to its cloud equivalent (PH1-03)
- *Optional, only after G2 and the student's explicit "go":* AWS track baseline in Terraform (IAM users/roles, one CloudTrail trail → S3, USD 1 budget alarm, **no compute**) + Wazuh aws-s3 module. Otherwise, set up the dataset replay pipeline (O2).
- 24 h **benign baseline** capture (for FP measurement later)

**Exit criteria (G2):** every source in the catalogue has events in the last 24 h; health dashboard green; disk usage within budget.

### S3: Detection engineering I (weeks 7-8)
**Loop per rule (purple-team increment):** write the Sigma rule → implement Wazuh XML → positive/negative test logs → detonate the matching attack procedure → observe → tune → document.
**Tasks**
- Repo layout: `detections/<id>/{rule.sigma.yml, wazuh.xml, tests/, README.md}`
- CI: sigma-cli check, xmllint, wazuh-logtest in a container if feasible
- Rules 1-8 from the candidate list (SSH, accounts, FIM, K8s exec/privileged/RBAC/secrets)
- Spike: Sigma → Wazuh conversion tooling (R09)

**Exit criteria:** 8 rules green in CI and proven by a live detonation.

### S4: Detection engineering II (weeks 9-10)
**Tasks**
- Rules 9-18: Falco (shell, miner, escape), MinIO (public bucket, mass download, new IP, new key, audit disabled), Suricata (scan), TI
- **Correlation**: ≥ 2 rules (brute force → success; new key → mass download)
- AbuseIPDB + OTX enrichment (integration + caching)
- ATT&CK Navigator layer + SOC dashboard + ATT&CK dashboard
- CSPM run: Prowler (K8s) + kube-bench; link findings to lab weaknesses
- *Optional:* AWS rules A1-A6 against CloudTrail (real or replayed)

**Exit criteria (G3):** ≥ 15 documented, tested, ATT&CK-mapped rules; coverage matrix committed; detection catalogue doc.

### S5: Attack simulation and validation (weeks 11-12)
**Tasks**
- Campaign plan for the 6 PFA scenarios: access-key theft (MinIO key / K8s SA token, plus AWS if that track is on), IAM enumeration, bucket exfiltration, cryptominer (simulated), container escape, SSH brute force
- Tooling: Stratus Red Team (K8s + AWS techniques), Atomic Red Team (Linux), Hydra, Nmap, miner simulator; every script carries the target allow-list
- Measure for each run: alert generated (Y/N), rule ID, **MTTD** (attack timestamp → alert timestamp), false positives during the run and in the 24 h baseline
- Re-run after tuning; report before/after
- *Stretch (O3):* Isolation Forest notebook on exported events vs rule results

**Exit criteria (G4):** attack test report (DEL-06) with the PFA table complete for each scenario.

### S6: Alerting, response and automation (weeks 13-14)
**Tasks**
- `respond` profile: n8n + TheHive (or the DFIR-IRIS fallback) + Telegram bot
- Wazuh integratord → n8n webhook (severity ≥ threshold)
- **Playbook 1: compromised access key** (rules 14/15/13): enrich (TI, key owner) → TheHive case → Telegram → **disable the MinIO key** (AWS: `UpdateAccessKey Inactive` on the optional track)
- **Playbook 2: SSH brute force → login** (rules 1/2/18): enrich IP → case → **Wazuh active response firewall-drop** → notify
- **Playbook 3: malicious container (miner/escape)** (rules 9-11): case → **quarantine the pod via deny-all NetworkPolicy + scale the deployment to 0** → notify
- Each playbook documented in NIST SP 800-61 phases (preparation, detection & analysis, containment, eradication, recovery, lessons learned)
- Demo runbook + dry run

**Exit criteria (G5):** the 3 playbooks run end to end without manual steps (except analyst approval where intended); recordings captured.

### S7: Finalisation (weeks 15-16)
- Final report (French), architecture dossier final, cleaned repo (README, quick-start, no secrets: final gitleaks scan)
- **Backup demo video recorded by the middle of week 15**
- Slides; 2 rehearsals with timing; demo cold-start test
- Destroy any cloud resources; final billing check (AWS track)

## 3. Weekly rhythm
- **Weekly supervisor meeting** (mandatory, CON-06): notes in `docs/meetings/YYYY-MM-DD.md` (done / next / blockers / decisions)
- Sprint review + retro at the end of each sprint → update the risk register, decision log and traceability status
- After every lab session: `make down` (local) and `terraform destroy` (AWS track)

## 4. Cut order if late (protects the MUSTs)
1. O4 Prometheus/Grafana → 2. O5 Cortex/MISP → 3. O6 Zeek/Caldera/Pacu → 4. O3 ML notebook → 5. O1 AWS track (keep the O2 replay) → 6. CSPM → 7. extra behavioural rules beyond 15.
**Never cut:** ≥ 15 rules, 6 scenarios + report, 3 playbooks, IaC rebuild, backup video.

## 5. Mandatory vs optional per sprint

| Sprint | Mandatory | Optional (only if the sprint goal is already met) |
|---|---|---|
| S1 | Lab as code, spikes | — |
| S2 | All local sources ingested | AWS track baseline after G2 + explicit "go"; CloudTrail ingestion (real or replay); Prometheus |
| S3 | 8 rules | Sigma-converter tooling |
| S4 | 15+ rules, TI, ATT&CK matrix | AWS rules A1-A6; MISP |
| S5 | 6 scenarios + report | Isolation Forest; Caldera |
| S6 | 3 playbooks E2E | Cortex analysers; e-mail/Slack channels |
| S7 | Report, video, defence | — |

## 6. Binôme role split (proposed)

Each partner owns one half, but both write detections, so both can explain the whole system at the defence.

| | Partner A: "Platform / Blue" | Partner B: "Lab / Red" |
|---|---|---|
| Owns | Wazuh, collection, decoders, dashboards, n8n/TheHive/Telegram, playbooks | Terraform/Ansible lab, Kubernetes, MinIO, attack scenarios, CSPM, optional AWS track |
| S1 | Spike SP-4 (RAM), Wazuh install test | Lab as code, spikes SP-1/2/3 |
| S2 | Sources → Wazuh, decoders, health dashboard | Audit logging on K8s/MinIO, Falco, Suricata |
| S3-S4 | Implements and tests half of the rules | Writes the attack procedure for each rule, implements the other half |
| S5 | Measurements (MTTD, FPs), report tables | Runs the attack campaign |
| S6 | n8n playbooks, TheHive | Containment actions (key disable, pod quarantine) |
| S7 | Report chapters on detection + response | Report chapters on lab + attacks; demo video |
| Machine | Runs the SIEM + response stack (friend's machine, if confirmed) | Runs the lab (this laptop) |

Rule: every pull request is reviewed by the other partner.
