# config/alerts/

Alert notifications (Sprint 6). Setup and test: [docs/notification-setup.md](../../docs/notification-setup.md).

```
channels.json   OpenSearch Notifications: SMTP sender (Mailpit, lab) + "PFA SOC e-mail" channel
monitors.json   8 OpenSearch Alerting query monitors on wazuh-alerts-* (incl. "Detection rule fired", Sprint 7)
                (severity, auth failures, K8s privileged activity, storage, Falco,
                 agent disconnected, ingestion stalled)
```

```powershell
python scripts/alerts.py deploy   # create or update channels and monitors (idempotent, by name / config_id)
python scripts/alerts.py test     # channel test message + dry run of every monitor + end-to-end e-mail check
```

## Rules
- Monitors query **indexed** fields and rule groups only (docs/log-schema.md). A new monitor needs a matching ingestion or detection rule first.
- Every action is throttled, so a burst sends one e-mail per throttle window, not one per event.
- The Mailpit channel is for the lab only (no auth, no TLS, loopback UI). For production, replace `pfa-smtp-mailpit` with an authenticated TLS relay, or add a webhook / Slack / Teams / Telegram channel (same `destination_id`).
