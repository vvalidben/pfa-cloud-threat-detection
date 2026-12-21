# Threat intelligence (Sprint 9)

Sprint 9 adds IP-reputation enrichment to the detection pipeline. One provider was chosen (AbuseIPDB) and integrated as a Wazuh
custom integration. It looks up the **public** IPs found in alerts of level 7 and above, caches the results, and sends an
**enrichment event** (log source LS-16) back into the SIEM. The new detection DET-18 alerts on a malicious reputation.

**Status (2026-12-21):**

| Stage | Result | Evidence |
|---|---|---|
| Provider compared and selected | AbuseIPDB (§1-2, DEC-018) | this document |
| Implemented | adapter, settings, rules 100170-100173, DET-18 (101180, 101181, 101189) | `config/threat-intel/`, `detections/rules/wazuh/DET-18.xml` |
| Deployed | integration enabled in the running manager (`wazuh-integratord`), DET-18 loaded (3 rules) | `test_detections.py deployed` |
| Offline tests | **53/53** (eligibility, real lab alerts, reputation, cache, storm control, every failure mode) | `tests/threat-intel/` |
| Rule-engine tests | DET-18 **9/9** in `wazuh-logtest`; full regression **163/163** | `reports/detection-test-results.csv` |
| Pipeline, end to end | **11/11** with a local fixture provider inside the manager (no Internet): enrichment indexed 0-2 s after its source alert; every source alert indexed, including under outage, HTTP 429 and no key | `reports/threat-intel-test-results.csv` |
| **Live provider** | **Verified 2026-12-21**: key configured, 4 real AbuseIPDB lookups through the deployed pipeline; DET-18 fired on a real malicious IP and reached both e-mail monitors; declared live cases **2/2** | §11, `reports/threat-intel-test-results.csv` |

Nothing in this sprint blocks, quarantines or disables anything. An external score is shown to the analyst, who decides.

## 1. Comparison

Criteria come from the brief and the lab's constraints: a 16 GB laptop with its memory already committed, about 33 GB of free
disk, no budget, and a SIEM that must keep detecting when a third party fails.

| | **MISP** | **AlienVault OTX** | **AbuseIPDB** |
|---|---|---|---|
| What it is | Self-hosted threat-sharing platform (events, attributes, feeds, galaxies) | Free community TI service (LevelBlue): "pulses" of IOCs | Free IP-abuse report database with a reputation API |
| Answer for one IP | Matching attributes from the feeds you import | Number of pulses that list it, plus their tags | `abuseConfidenceScore` 0-100, reports, distinct reporters, last report, ISP, usage type, country, Tor |
| Confidence information | None: an attribute is present or absent, plus its tags and feed metadata | None: a pulse count, and large pulses list shared infrastructure | **Yes**: a score designed as a confidence of abuse, plus reporter counts and recency to weigh it |
| Cost and limits | Free software. Feeds sync daily | Free key. About 10 000 requests per hour with a key ([LevelBlue][otx]) | Free key: 1 000 checks per day ([AbuseIPDB][abuse-old]). Limits are returned in `X-RateLimit-*` headers ([docs][abuse-docs]) |
| Hosting | MySQL + Redis + web workers: several GB of RAM and disk | SaaS | SaaS |
| Wazuh integration | Community scripts, or MISP's own API | CDB lists built from pulses (offline), or API calls | Custom integration (the pattern Wazuh uses for VirusTotal) |
| Privacy | Nothing leaves the host | The IP is sent | The IP is sent |
| Fit here | **No**: the laptop has no RAM left for it (DEC-008 already made it optional), and it would add a platform to run, not a reputation | **Second**: good for bulk IOC lists later (CDB), weak as a per-IP verdict | **Chosen** |

## 2. Selection: AbuseIPDB (DEC-018)

- It is the only one of the three that returns a **reputation with a confidence** for a single IP, which tasks 4 to 6 ask for.
- It needs no infrastructure. MISP would need several GB of RAM on a host that has none left.
- Its quota and errors are explicit (`X-RateLimit-*`, HTTP 429 with `Retry-After`), so the adapter can respect them (task 7).
- It fits the Sprint 1 design (architecture §7.4: "AbuseIPDB custom integration for public IPs only, cached 24 h, LS-16").
- OTX stays the natural next step, as offline CDB lists of pulse IOCs (no per-alert call). MISP stays optional.

The free quota is taken as 1 000 checks per day. AbuseIPDB's current documentation describes the headers but not the free figure,
so the adapter trusts the headers it receives: a different plan works without code changes.

## 3. How it works

```mermaid
flowchart LR
  EV["Lab event"] --> AN["analysisd rules"]
  AN --> AL["Alert (written and indexed first)"]
  AL -- "level >= 7" --> IN["wazuh-integratord"]
  IN --> AD["custom-pfa-threatintel.py"]
  AD -- "public IP in an allow-listed field?" --> CA{"Cache / pause / budget"}
  CA -- "miss" --> AB["AbuseIPDB /api/v2/check (HTTPS, key from file)"]
  CA -- "hit" --> OUT
  AB --> OUT["Enrichment or status event"]
  OUT -- "queue socket" --> AN2["Rules 100170-100173, DET-18"]
  AN2 --> IDX[("wazuh-alerts-*")]
```

- **Isolation.** The original alert is written by analysisd **before** integratord sees it. The adapter runs as a separate
  process for each alert, outside analysisd. It catches every exception and always exits 0. A provider outage, a quota, a bad
  key or a bug in the adapter only means the alert is not enriched (verified in §10 and in tests).
- **Agent kept.** The enrichment event is framed like Wazuh's own integrations (`1:[id] (name) ip->pfa-threat-intel:{json}`), so
  it carries the agent of the original alert.
- **Link to the original.** `threat_intel.alert` holds the original alert's `id`, rule, level, description, ATT&CK ids and agent.

## 4. What is sent to the provider

Only the IP address and `maxAgeInDays=90`, nothing else from the alert. An IP is sent only if all of these hold:

- it comes from an **allow-listed field**: `data.srcip`, `src_ip`, `dest_ip`, `dstip`, `aws.sourceIPAddress`, `sourceIPs` (list)
  or `remotehost`. The list was measured on the 1 841 alerts of level 7 and above in the index. Scanning every field instead would
  turn SCA control numbers such as `4.1.1.1` into "IPs": 188 false hits;
- it is a valid address. CloudTrail sometimes holds a service name, such as `cloudformation.amazonaws.com`;
- it is public and routable: not private, CGNAT, loopback, link-local, multicast, reserved, unspecified or documentation. Python's
  `is_global` alone accepts multicast (`228.139.46.252` passed it), so those classes are excluded one by one;
- it is not known good: the lab's resolvers `1.1.1.1` and `9.9.9.9`, which carried 31 894 of the lab's public flows;
- the alert is not one of ours (group `pfa_threat_intel`: no loops);
- it is not from the **flaws.cloud replay**. That dataset is anonymised: its "source" IPs include `228.139.46.252` (multicast)
  and `255.253.125.115` (reserved), which no API caller can have. The public-looking ones therefore belong to unrelated real
  hosts, and their reputation would be someone else's.

At most 3 IPs are looked up per alert. Documentation ranges (RFC 5737) are accepted **only** when the provider is on loopback,
which is the fixture used by the tests.

Measured outcome: in the current index, **no** alert has an IP that may be sent. That is the lab's design (AL-02: no public IPs;
run mode blocks egress). Live lookups will come from labelled test events (§11) or from a lab connected to the Internet.

## 5. Reputation and confidence

The enrichment event (`data.threat_intel.*` in the index):

| Field | Meaning |
|---|---|
| `provider` | `abuseipdb`, or `abuseipdb-fixture` for test data from the loopback fixture |
| `status` | `ok`, or a status event: `disabled`, `rate_limited`, `budget_exhausted`, `auth_error`, `provider_error` |
| `indicator` | `value`, `role` (source/destination), `field` |
| `reputation` | `abuse_confidence` (0-100), `total_reports`, `distinct_reporters`, `last_reported`, `recent`, `country`, `usage_type`, `isp`, `domain`, `is_tor`, `is_whitelisted` |
| `verdict` | from the score: `malicious` (>= 75), `suspicious` (25-74), `low_risk` (reported, < 25), `no_reports`, `known_good` (provider whitelist) |
| `confidence` | how far the verdict can be trusted (below) |
| `cache` | `miss` (looked up now) or `hit`; `checked_at` is when the provider answered |
| `suppressed_repeats` | repeats of this IP for this rule folded since the last event |
| `action` | always `none: enrichment only, no automatic block` |
| `alert` | the original alert: `id`, `rule_id`, `rule_level`, `rule_description`, `mitre_ids`, `agent`, `timestamp` |

**Reputation** is AbuseIPDB's score. **Confidence** is our trust in the verdict:

| Verdict | high | medium | low |
|---|---|---|---|
| malicious | >= 3 distinct reporters **and** a report in the last 30 days | otherwise | - |
| suspicious | - | >= 2 distinct reporters and a recent report | otherwise |
| known_good | - | always (provider whitelist) | - |
| low_risk, no_reports | - | - | always: absence of reports is weak evidence, **not** "clean" |

## 6. Rules

| Rule | Level | When | Purpose |
|---|---|---|---|
| 100170 | 0 | any `integration: pfa-threat-intel` event | base (LS-16) |
| 100171 | 3 | `status: ok` | every enrichment is indexed, for hunting and dashboards |
| 100172 | 5 | `rate_limited`, `budget_exhausted`, `auth_error`, `provider_error` | enrichment degraded: visible, below the e-mail monitors |
| 100173 | 3 | `disabled` (no key) | at most one per hour |
| **101180** | **12** | DET-18: verdict `malicious` | alerting: *High severity* and *Detection rule fired* monitors |
| 101181 | 7 | DET-18 context: verdict `suspicious` | analyst context, no e-mail |
| 101189 | 3 | child of 101180/101181 when `provider` ends in `-fixture` | test data never raises a real-looking alert |

**No automatic blocking.** `ossec.conf` has no `<active-response>`, and a test fails if one appears. The Sprint 1 design had
DET-18 drive a firewall drop; that is withdrawn (DEC-018). An external score can be wrong (shared hosting, recycled cloud IPs,
scanners that hit everyone), so containment stays an analyst decision (PB-02).

## 7. Failures and rate limits

| Situation | Behaviour | Event | Test |
|---|---|---|---|
| No key (`ABUSEIPDB_API_KEY` empty) | nothing sent | `disabled` (100173), once per hour | unit, e2e |
| HTTP 429 | lookups paused until `Retry-After` (else `X-RateLimit-Reset`, else 1 h); no retry | `rate_limited` (100172) with `until` | unit, e2e |
| `X-RateLimit-Remaining` <= 50 | result kept, then lookups paused until the reset | `budget_exhausted` | unit |
| Local budget (900 checks per UTC day) used | paused until midnight UTC | `budget_exhausted` | unit |
| HTTP 401/403 | paused 1 h (a bad key is not retried per alert) | `auth_error` | unit |
| HTTP 5xx, timeout (5 s), DNS, refused, TLS | one retry after 1 s, then the IP is cached as an error for 10 min | `provider_error`, at most one per 10 min | unit, e2e |
| HTTP 200 with a non-JSON body | treated as provider error | `provider_error` | unit |
| HTTP 400/404/422 (address refused) | cached as not applicable for 7 days, silent | none | unit |
| Bug, unreadable alert, missing settings | logged to `integrations.log` (never the key), exit 0 | none | unit |
| Plain `http://` to a non-loopback provider | refused before any request | `provider_error` | unit |

Status events are rate-limited per kind, so an outage during an alert storm gives one event, not thousands.

## 8. Caching and storm control

SQLite at `/var/ossec/queue/pfa-threat-intel/cache.sqlite` (Docker volume, WAL mode, shared safely by concurrent integratord
children):

| Entry | TTL | Why |
|---|---|---|
| reputation | 24 h | scores change slowly; the free quota is 1 000 per day |
| provider error | 10 min | retry later without hammering a failing API |
| address refused (4xx) | 7 days | the answer will not change |

The adapter also checks a **dedupe gate** before the cache: one enrichment per IP per source rule per 10 minutes. Repeats are
counted and reported in the next event's `suppressed_repeats`. This is storm control without `ignore`, which drops events on
single-event rules (Sprint 8). The budget, the pauses and the gate live in the same database.

## 9. Secrets and configuration

- The key lives only in `.env` (git-ignored) as `ABUSEIPDB_API_KEY`. `scripts/siem.py bootstrap` writes it through **stdin** to
  `/var/ossec/etc/pfa-threat-intel/abuseipdb.key` (0640 root:wazuh). The integration runs as `wazuh` and reads it there.
- It is never in `ossec.conf` (no `<api_key>`), a command line, the repository, a log or bootstrap's output, which only prints
  `present` or `absent`. A test refuses settings with a key-like field.
- Rotation: change `.env`, then run `python scripts/siem.py bootstrap`. The file is replaced only if it differs.
- TLS: the manager's bundled Python has **no CA store** (the default context loads 0 certificates). The adapter verifies the
  provider with the bundled `certifi` bundle and never disables verification.
- Settings: [config/threat-intel/threat-intel.json](../config/threat-intel/threat-intel.json) (provider URL, timeouts, TTLs,
  budget, verdict thresholds, IP fields, skips, known-good IPs). Bootstrap syncs the script, the settings and the launcher (the
  image's own generic Python launcher), and creates the cache directory (0750 wazuh).

## 10. Tests

| Level | What | Result |
|---|---|---|
| Offline (`pytest tests/threat-intel`) | fixtures: 6 **real** lab alerts and **synthetic** provider responses (documentation-range IPs, response shape from the API docs) | 53/53 |
| Rule engine (`test_detections.py logtest --only DET-18`) | 9 enrichment events produced **by the adapter** from a real DET-22 alert | 9/9; regression 163/163 |
| Pipeline (`test_threat_intel.py e2e`) | real CloudTrail detection alerts → integratord → deployed adapter → **local fixture provider** in the manager → enrichment in the index | **11/11** (run `20261221T232537Z`) |
| Live (`test_threat_intel.py live --ip X [--expect R]`) | real AbuseIPDB lookups in labelled test events (AL-02) | **4/4**, of which 2 declared DET-18 cases (§11) |

End-to-end cases:

| e2e case (real detection alert from a replayed CloudTrail record, documentation-range IP) | Result in the index |
|---|---|
| malicious IP (`203.0.113.66`) | 101180 matched, kept at 101189 (fixture provider), verdict malicious, cache miss, 1 s after the source alert |
| suspicious IP | 101181 matched, kept at 101189, verdict suspicious |
| IP without reports | 100171, verdict no_reports, confidence low |
| same malicious IP, other rule | 101189, **cache hit**: the provider saw one request for this IP in total |
| provider outage (HTTP 503) | 100172 `provider_error` after one retry (2 requests); source alert indexed |
| HTTP 429 | 100172 `rate_limited`; the next lookup, during the pause, was **not sent**; both source alerts indexed |
| no API key | 100173 `disabled`; nothing sent; source alert indexed |
| private IP, flaws.cloud marker | no request, no enrichment; source alerts indexed |
| provider-side count | exactly `{.66: 1, .67: 1, .68: 1, 503: 2, 429: 1}`: cache, retry, skips, pause and no-key all held |

The deployed settings and the (empty) key are restored after the run, and the fixture provider is stopped. The first attempt
(`…T232258Z`, 3/11) ran while integratord had disabled the integration (TI-2). Even then all 11 source alerts were indexed.

## 11. Live integration (verified 2026-12-21)

**Setup.** The free key went into `.env` (`ABUSEIPDB_API_KEY`, git-ignored). `python scripts/siem.py bootstrap` printed
`threat-intel API key: present: live lookups enabled (changed)`, and the manager holds it as an 80-byte 0640 root:wazuh file.

**Runs** (each one injects a labelled CloudTrail test event whose source IP is the address below; the DET-15 alert it raises is
enriched by the deployed integration):

| IP | Why this IP | Declared expectation | Result in the index | AbuseIPDB answer |
|---|---|---|---|---|
| 118.25.6.39 | AbuseIPDB's own documentation example | connectivity check | 100171 `no_reports`, cache miss, 1 s after the source alert | score 0, 0 reports, Tencent Cloud (CN), data center |
| 43.157.200.91 | AbuseIPDB blacklist (score 100, reported minutes before) | connectivity check | **101180 DET-18**, level 12 | score 100, 7 260 reports, confidence high |
| 220.165.85.39 | AbuseIPDB blacklist | **101180** | **101180 DET-18**: PASS | score 100, 1 562 reports, confidence high |
| 1.0.0.1 | public resolver, not on the lab's known-good list | **100171, no DET-18** | 100171 `known_good`, no DET-18: PASS | whitelisted by AbuseIPDB, score 0, 150 reports |

- **SIEM alert:** the DET-18 alert of 23:43:23 UTC reached Mailpit through both monitors within about a minute: *High severity
  alert* and *Detection rule fired (DET-xx)*.
- **Quota:** the production cache holds the looked-up IPs (24 h), the local budget counted each check, and no pause was triggered.
  The one `blacklist` call used to find current malicious IPs was made from the host (5 such calls per day on the free plan).
- **Evidence:** only the two declared runs (`--expect`) count as DET-18's `verified` stage in `reports/detection-test-results.csv`.
  The connectivity checks and the fixture e2e runs do not.

To repeat: `python scripts/test_threat_intel.py live --ip <public IP> --expect 101180` (or `100171` for a benign IP). Every run
sends that one IP to AbuseIPDB.

## 12. Findings

| # | Finding | Fix |
|---|---|---|
| TI-1 | A rule field `^(a\|b)$` without `type="pcre2"` made analysisd refuse the whole `pfa_ingestion_rules.xml`, and the manager was **down for 10 minutes** (22:48-22:58 UTC) | fixed rule; `bootstrap` now runs `wazuh-analysisd -t` before any reload or restart and stops on error; `validate.py` refuses group alternation without pcre2 (regression test) |
| TI-2 | `wazuh-integratord` checks for integration files only at start: it started before bootstrap installed the launcher and disabled the integration ("File not found inside 'integrations'"); the first e2e run failed 8 of 11 cases on it | bootstrap restarts `wazuh-integratord` alone when the launcher is installed |
| TI-3 | The manager's Python has no CA store | `certifi` bundle, verification kept |
| TI-4 | The flaws.cloud replay IPs are anonymised (multicast and reserved "sources") | never sent |
| TI-5 | Free-text and SCA fields hold IP-like strings | explicit field allow-list |
| TI-6 | Even with the integration broken (TI-2), all 11 source alerts were indexed | confirms the isolation design |
| TI-7 | Real AbuseIPDB data: 118.25.6.39 had `lastReportedAt` 2026-11-30 but 0 reports in the 90-day window (`totalReports` and the score follow `maxAgeInDays`, the date does not) | the verdict uses the score and counts only; `recent` is informational |
| TI-8 | The Wazuh JSON decoder emits numbers as strings, so `abuse_confidence` was indexed as `keyword` and a `>= 75` range filter compared text | `pfa-alerts-overrides` maps the reputation counts as integers (from the next daily index); verified on a probe index: type integer, range filter matches |

## 13. Limits and next steps

- Live verification uses labelled test events: the lab itself has no public IPs (AL-02). Real enrichments will appear only when the lab talks to the Internet.
- No false-positive replay for DET-18 yet: there is no corpus of real enrichments (they need real public IPs).
- One provider and IPs only: no domains, URLs or hashes. OTX pulses as CDB lists would add offline, quota-free matching.
- `country` is now available per IP: a base for the planned geo detections ("unusual country"), not built here.
- Reputation is about the IP's past elsewhere, not this lab. The verdict never replaces investigation.

[otx]: https://www.levelblue.com/blogs/levelblue-blog/the-upgraded-alienvault-otx-api-ways-to-score-swag
[abuse-old]: https://abuseipdb.com/api.html
[abuse-docs]: https://docs.abuseipdb.com/
