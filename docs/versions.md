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
| Provider taliesins/hyperv | 1.2.1 ✅ (exact) | envs/lab; community provider, last release 2024-02 (R24) |
| Provider hashicorp/archive | ~> 2.8.1 ✅ (lock 2.8.1) | envs/lab |
| Provider hashicorp/kubernetes | ~> 3.6.0 ✅ (lock 3.6.0) | envs/k8s-baseline |
| Provider hashicorp/aws | ~> 6.74.0 ✅ (lock 6.74.0; 6.75.0 too recent) | envs/aws |
| actions/checkout | v7.0.1 @ `3d3c42e5` ✅ | CI (pinned by commit SHA) |
| actions/setup-python | v7.1.0 @ `6d4fd22b` ✅ | CI |
| hashicorp/setup-terraform | v4.0.1 @ `dfe3c3f8` ✅ | CI |

## Lab and platform components (to pin at build time)

| Component | Target | Notes |
|---|---|---|
| Ubuntu Server cloud image (VMs) | 24.04 LTS, release **20261017** ✅ | `infra/host/prepare-base-image.sh` (SHA-256 `04e8f246…5b6c94` pinned) |
| k3s | current stable 1.3x 🎯 | pin `INSTALL_K3S_VERSION` |
| Wazuh (manager, indexer, dashboard, agents) | 4.14.x 🎯 | agents ≤ manager version; confirm from official release notes |
| Falco (Helm chart) | current stable 🎯 | modern eBPF probe |
| Fluent Bit (Helm chart) | current stable 🎯 | |
| Suricata | 7.x 🎯 | Ubuntu PPA / distro package |
| MinIO | last community build, **pinned by digest** 🎯 | maintenance mode (AL-10); SeaweedFS fallback |
| PostgreSQL | 16 or 17 🎯 | |
| n8n | 1.x 🎯 | |
| TheHive | 5.x 🎯 | licence terms to check (R08); DFIR-IRIS fallback |
| kubectl / Helm | matching k3s minor / 3.x 🎯 | |
| Stratus Red Team, Atomic Red Team | current release 🎯 | attack sprint |
