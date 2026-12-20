# config/siem/

Wazuh 4.14.11 single node (DEC-002), deployed on Docker Desktop by `scripts/siem.py`. Full description: [docs/siem-deployment.md](../../docs/siem-deployment.md).

```
docker-compose.yml               manager + indexer + dashboard (hardened from wazuh-docker v4.14.11 single-node)
certs.yml                        input of the certificate generator (one private CA per deployment)
wazuh/ossec.conf                 manager configuration (remote, authd with password, ruleset, aws-s3 wodle disabled)
wazuh/local_internal_options.conf  decoder field limit 1024, internal log retention 7 d
wazuh/rules/pfa_ingestion_rules.xml  ingestion/canary rules 100100-100111 (not detections)
wazuh/rules/pfa_workload_rules.xml   workload sources 100120-100152 (Nginx, Falco, MinIO, shop-api, PostgreSQL), logtested + active since 2026-12-20
indexer/opensearch.yml           TLS, security plugin, audit log, disk watermarks
indexer/internal_users.tmpl.yml  users as {{HASH:<ENV>}} placeholders (bcrypt at deploy time)
indexer/ism/pfa-retention.json   retention: 7 d alerts/monitoring/audit, 3 d archives
dashboard/opensearch_dashboards.yml  TLS, full verification to the indexer, 15-min sessions, UTC display
.runtime/                        GENERATED, git-ignored: certs/, internal_users.yml, authd.pass
```

Agent group configuration (what each agent collects) lives in [config/agents/](../agents/) and is mounted into the manager from there.

```powershell
python scripts/siem.py prepare | up | bootstrap | health | down
```

## Rules
- Certificates, password hashes, `client.keys` and `authd.pass` are generated at deploy time into `.runtime/` (git-ignored) or live in Docker volumes. Never commit them.
- Passwords come from `.env` only. No default password of the upstream images survives (`siem.py prepare` refuses to run with `CHANGE_ME` values).
- Nothing is published on `0.0.0.0`: UI and APIs on 127.0.0.1, agent ports on 10.10.10.1.
- Change a mounted file, then run `python scripts/siem.py bootstrap`. The image copies mounted files only when the container is created, and bootstrap syncs them.
- Detection rules do not live here: they go to `detections/rules/wazuh/` (detection sprints).
