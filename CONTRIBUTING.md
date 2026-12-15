# Development workflow

How the binôme works on this repository. Setup: [docs/prerequisites.md](docs/prerequisites.md).

## 1. Daily loop

```text
git switch main && git pull
git switch -c <type>/<short-topic>        # e.g. det/det-07-crb-admin, infra/k3s-audit, docs/threat-model
… edit …
python scripts/validate.py                 # same checks as CI (tools not installed are SKIPped)
python -m pytest -q
git commit                                 # pre-commit runs gitleaks, yamllint, fast validation
git push -u origin HEAD                    # open a pull request
```

**Branch types:** `det/` detections · `infra/` IaC · `cfg/` config · `pb/` playbooks · `docs/` · `ci/` · `fix/`.

**Commits** follow [Conventional Commits](https://www.conventionalcommits.org/): `feat(det): add DET-07 cluster-admin binding rule`, `fix(infra): pin k3s version`, `docs(arch): update flow matrix`.

## 2. Pull requests

- Every change goes through a PR reviewed by **the other partner** (SC-80); `main` is protected.
- CI (`.github/workflows/ci.yml`) must be green:
  - gitleaks on the full history;
  - `validate.py --strict` + tooling tests;
  - Terraform fmt/validate;
  - ansible-lint;
  - actionlint.
- Fill in the PR template: requirement / decision IDs, how it was tested, secrets checklist.
- A change to IPs, ports, identities or data flows updates `docs/architecture.md` (and the diagram `.mmd`) **in the same PR**.

## 3. What `scripts/validate.py` enforces

| Check | Fails when |
|---|---|
| `hygiene` | a committable file is `.env`, Terraform state/vars/plan, a key/cert, kubeconfig, Wazuh `client.keys`/`authd.pass`, a capture, a VM image, `reports/raw/`, a log outside `tests/`, or > 1 MB; or a required `.gitignore` pattern is missing |
| `secrets` | a high-signal secret pattern appears (full scan: gitleaks) |
| `env` | `.env.example` contains a real-looking value for a secret key |
| `csv` / `matrix` / `diagrams` | the CSVs are malformed, the generated matrix or embedded diagrams are stale |
| `detections` | metadata violates the schema, references unknown TM/LS IDs, reuses a rule id, or an `implemented` detection lacks its Sigma/Wazuh/tests files |
| `allowlist` | an attack target is outside 10.10.10.0/24, is the host/attacker, or an AWS account id is committed |
| `yamllint` / `sigma` / `terraform` / `ansible` | the corresponding linter fails (once there is code to lint) |

## 4. Working on detections

Follow [detections/README.md](detections/README.md): metadata → Sigma → Wazuh XML → positive/negative tests → `status: implemented` → `python scripts/build_matrix.py`. A detection is only `validated` after a purple-team detonation recorded in the attack scenario files.

## 5. Diagrams

Edit `docs/diagrams/*.mmd` only, then `python scripts/sync_diagrams.py`. Never edit the copies embedded in the docs.

## 6. Secrets

- Secrets live only in `.env` (created by `python scripts/init_env.py`) and in tool-generated, git-ignored files.
- Never put secrets in issues, PR descriptions, meeting notes or chat messages.
- **If a secret is committed or pushed:**
  1. Revoke or rotate it immediately (regenerate `.env` with `init_env.py --force` for lab secrets).
  2. Remove it from history before anyone else pulls, if possible.
  3. Record it in the risk register (R04). Rotation is the real fix; history rewriting is only cleanup.

## 7. Lab sessions

- Attack code obeys [docs/rules-of-engagement.md](docs/rules-of-engagement.md) and loads `tests/attack-scenarios/allowlist.yml`.
- End every session in **run mode** (no egress) or with the lab stopped. On the AWS track, end with `terraform destroy` and a billing check.

## 8. Definition of done (any task)

- [ ] `python scripts/validate.py` passes and CI is green
- [ ] Tests added or updated (detections: positive + negative)
- [ ] Docs updated: architecture, decision log, traceability status, versions if a version changed
- [ ] Reviewed and approved by the other partner
