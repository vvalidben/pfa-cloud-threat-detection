# Version register

> Single place for every pinned version (R19). Rule: pin releases **at least two weeks old** and prefer an LTS line. Update this file in the same pull request as any version change.
> Status: ✅ pinned and in use · 🎯 target line, exact pin recorded at install/build time.

## Development and CI tooling (pinned 2026-12-15)

| Component | Version | Where pinned |
|---|---|---|
| Python | 3.12 | CI `PYTHON_VERSION`, docs |
| pre-commit | 4.7.0 ✅ | requirements-dev.txt |
| yamllint | 1.38.0 ✅ | requirements-dev.txt, .pre-commit-config.yaml |
| PyYAML | 6.0.4 ✅ | requirements-dev.txt (6.0.5 released the day of pinning: skipped) |
| jsonschema | 4.26.0 ✅ | requirements-dev.txt |
| pytest | 9.2.0 ✅ | requirements-dev.txt |
| sigma-cli | 4.1.0 ✅ (pulls pySigma 2.4.x) | requirements-dev.txt (4.2.0 too recent: skipped) |
| ansible-core | 2.21.6 ✅ | requirements-ansible.txt (2.22+ needs Python 3.13; Ubuntu 24.04 has 3.12) |
| ansible-lint | 26.11.1 ✅ | requirements-ansible.txt |
| pre-commit-hooks | v6.0.0 ✅ | .pre-commit-config.yaml |
| gitleaks | v8.30.1 ✅ | .pre-commit-config.yaml, CI (checksum verified) |
| actionlint | 1.7.12 ✅ | CI |
| Terraform | 1.17.2 ✅ | CI + local (winget, 2026-12-15); `required_version >= 1.17.0, < 2.0.0` |
| Provider hashicorp/local | ~> 2.9.1 ✅ (lock 2.9.1) | envs/lab (cloud-init seed files). `taliesins/hyperv` and `hashicorp/archive` removed (DEC-015) |
| Provider hashicorp/kubernetes | ~> 3.6.0 ✅ (lock 3.6.0) | envs/k8s-baseline |
| Provider hashicorp/aws | ~> 6.74.0 ✅ (lock 6.74.0; 6.75.0 too recent) | envs/aws |
| actions/checkout | v7.0.1 @ `3d3c42e5` ✅ | CI (pinned by commit SHA) |
| actions/setup-python | v7.1.0 @ `6d4fd22b` ✅ | CI |
| hashicorp/setup-terraform | v4.0.1 @ `dfe3c3f8` ✅ | CI |

## Lab and platform components (to pin at build time)

| Component | Target | Notes |
|---|---|---|
| Ubuntu Server cloud image (VMs) | 24.04 LTS, release **20261017** ✅ | `infra/host/prepare-base-image.sh` (SHA-256 `04e8f246…5b6c94` pinned) |
| k3s | **v1.36.6+k3s1** ✅ (one minor behind latest; 2026-11-03) | `infra/ansible/roles/k3s/defaults` with binary SHA-256 `66ceb8e6…98c15` |
| Wazuh manager / indexer / dashboard | **4.14.11** ✅ (images `wazuh/wazuh-*:4.14.11`, release 2026-11-25) | config/siem/docker-compose.yml |
| Wazuh agent | **4.14.11-1** ✅ (`.deb`, SHA-256 `af1dd6e8…e8e89d` = apt index; `dpkg hold`) | infra/ansible/roles/wazuh_agent/defaults/main.yml |
| wazuh-certs-generator | 0.0.5 ✅ | scripts/siem.py (`CERT_IMAGE`), config/siem/certs.yml |
| bcrypt (Python) | 5.0.0 ✅ | requirements-dev.txt (indexer password hashes) |
| flaws.cloud CloudTrail dataset (Summit Route, 2020-10-09) | SHA-256 `f26c2b8d…ca2a96aa` ✅ | scripts/replay-cloudtrail.py (`DATASET_SHA256`) |
| Provider hashicorp/helm | ~> 3.3.0 ✅ (released 2026-09-02) | envs/k8s-workloads |
| Falco Helm chart | 9.2.2 ✅ (2026-10-30), driver `modern_ebpf` | modules/k8s-workloads (`local.charts`) |
| Fluent Bit Helm chart | 0.59.0 ✅ (2026-11-30) | modules/k8s-workloads |
| MinIO / minio-client | Chainguard `latest` @ `sha256:3614fc2e…` / `sha256:691a77d4…` ✅ (DEC-017) | modules/k8s-workloads (`local.images`) |
| PostgreSQL | 17.12-alpine @ `sha256:af0fdbc8…` ✅ | modules/k8s-workloads |
| Python (shop-api, traffic) | 3.12-slim @ `sha256:5b5fe805…` ✅ | modules/k8s-workloads |
| Mailpit (alert delivery, lab) | v1.34.1 @ `sha256:1c0beb8d…` ✅ (2026-11-30) | config/siem/docker-compose.yml |
| Playwright (Python, dashboard rendering check) | 1.65.3 ✅ (2026-12-01), uses the installed Chrome | requirements-dev.txt |
| nginx-unprivileged (shop-frontend) | 1.28.2 @ `sha256:0b31859f…` ✅ | modules/k8s-workloads |
| Docker Desktop engine | 29.7.2 (installed) | host; WSL 2 backend, mirrored networking (DEC-016) |
| Falco (Helm chart) | current stable 🎯 | modern eBPF probe |
| Fluent Bit (Helm chart) | current stable 🎯 | |
| Suricata | 7.x 🎯 | Ubuntu PPA / distro package |
| MinIO | last community build, **pinned by digest** 🎯 | maintenance mode (AL-10); SeaweedFS fallback |
| PostgreSQL | 16 or 17 🎯 | |
| n8n | 1.x 🎯 | |
| TheHive | 5.x 🎯 | licence terms to check (R08); DFIR-IRIS fallback |
| kubectl / Helm | matching k3s minor / 3.x 🎯 | |
| Stratus Red Team, Atomic Red Team | current release 🎯 | attack sprint |
