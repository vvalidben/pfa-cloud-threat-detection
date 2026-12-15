# tests/playbooks/

Tests for the n8n playbooks, using recorded alert payloads instead of real attacks.

| Test (planned) | Asserts |
|---|---|
| Happy path per PB | A recorded alert webhook creates a TheHive case, a Telegram message and the expected containment call |
| Kill-switch | With `CONTAINMENT_ENABLED=false` no containment API call is made (dry run logged) |
| Allow-list | A payload targeting a non-lab or platform resource is rejected (SC-62) |
| Forged webhook | An alert ID absent from the indexer triggers no action (SC-65) |
| Rate limit | A second alert for the same target within 10 min does not re-run containment |

Payload fixtures are synthetic JSON (`fixtures/*.json`) with lab identifiers only.
