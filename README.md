# Cloud Threat Monitoring & Detection Platform (PFA CIR 2026-2027)

> *Conception d'une plateforme de supervision et de détection des menaces dans le Cloud*. Supervised by Pr. JAADOUNI Hatim. Binôme project.

A reproducible blue-team lab with three parts:
1. A deliberately vulnerable **local private cloud** on Hyper-V (k3s, an S3-compatible object store with IAM-style keys, PostgreSQL), plus an optional real AWS control plane.
2. Monitoring by **Wazuh**, with Falco and Suricata as additional sensors.
3. Detection rules written as **Sigma → Wazuh** and mapped to **MITRE ATT&CK**, validated by attack simulation and wired to automated response (n8n, TheHive, Telegram).

**Status:** Sprint 2 (repository foundation) done. Architecture approved by the student (supervisor validation pending). No infrastructure provisioned yet.

## Quick start (development)

```powershell
py -3.12 -m venv .venv; .venv\Scripts\activate
pip install -r requirements-dev.txt
pre-commit install
python scripts/init_env.py      # local .env with random secrets (git-ignored)
python scripts/validate.py      # same checks as CI
python -m pytest -q
```

Full prerequisites: [docs/prerequisites.md](docs/prerequisites.md) · Workflow: [CONTRIBUTING.md](CONTRIBUTING.md)

## Repository layout

```
docs/                     Project documentation; diagrams/ holds the Mermaid sources
infra/terraform/          K8s objects, MinIO identities/buckets, optional AWS track
infra/ansible/            VM configuration, Wazuh agents, Suricata, k3s (run from WSL)
config/siem/              Wazuh manager config: decoders, CDB lists, integrations, ISM
config/collectors/        Agent groups, K8s audit policy, Falco, Fluent Bit, Suricata
config/dashboards/        Exported dashboard saved objects
detections/metadata/      Detection metadata DET-xx.yml: source of truth (+ schema.json)
detections/rules/         Sigma specifications and Wazuh implementations
playbooks/                Incident-response playbooks (NIST 800-61 docs + n8n workflows)
tests/detections/         Positive/negative synthetic events per detection
tests/integration/        End-to-end pipeline checks against the running lab
tests/playbooks/          Playbook tests with recorded alert payloads
tests/attack-scenarios/   Attack target allow-list (rules of engagement) and scenarios
tests/tooling/            Tests of the repository tooling
scripts/                  validate.py, build_matrix.py, sync_diagrams.py, init_env.py
reports/                  Reviewed reports and deliverables (reports/raw/ is git-ignored)
```

## Documentation

| Document | Purpose |
|---|---|
| [docs/project-scope.md](docs/project-scope.md) | Objectives, MUST/SHOULD/COULD scope, constraints, limitations |
| [docs/architecture.md](docs/architecture.md) | Five layers, components, network and trust boundaries, IAM, pipeline, detection, response |
| [docs/threat-model.md](docs/threat-model.md) | Threat scenarios TM-01..07, ATT&CK mapping, STRIDE of the platform |
| [docs/security-controls.md](docs/security-controls.md) | Control catalogue SC-xx and deliberate lab exceptions |
| [docs/log-source-matrix.csv](docs/log-source-matrix.csv) | Detection → log source → ATT&CK → test (generated from `detections/metadata/`) |
| [docs/requirements-traceability.csv](docs/requirements-traceability.csv) | Every PFA requirement → artefact → sprint → verification |
| [docs/technology-decision-matrix.md](docs/technology-decision-matrix.md) · [docs/decision-log.md](docs/decision-log.md) | Technology choices and decisions |
| [docs/risk-register.md](docs/risk-register.md) · [docs/roadmap.md](docs/roadmap.md) | Risks and plan |
| [docs/prerequisites.md](docs/prerequisites.md) · [docs/versions.md](docs/versions.md) | Setup and version register |
| [docs/rules-of-engagement.md](docs/rules-of-engagement.md) | What may be attacked, how, and by whom |
| [docs/state-of-the-art.md](docs/state-of-the-art.md) · [docs/cahier-des-charges.md](docs/cahier-des-charges.md) | État de l'art and cahier des charges (FR) |

## Ground rules

- **Never commit** credentials, Terraform state or raw logs. `.gitignore`, `scripts/validate.py` and gitleaks (pre-commit + CI) enforce it.
- **Attack only the lab:** [rules of engagement](docs/rules-of-engagement.md) and `tests/attack-scenarios/allowlist.yml`.
- **USD 0 budget.** Any cloud use is optional and ends with `terraform destroy`.
- **Every change goes through a pull request** reviewed by the other partner.
