# Incident evidence index

Reviewed in Splunk Web on 2026-12-20 UTC. **23 retained triggered-alert entries across all 12 detections** were reviewed with their original job metadata and available result rows. The case scope covers S01–S08. Exact independently recorded operator run windows were not available; the reports use event and dispatch times from Splunk, not calendar dates in the project plan.

| Incident | Scope | Trigger and scheduled-job evidence | Source-event evidence | Reproducible searches |
|---|---|---|---|---|
| [IR-01](../../incident-reports/IR-01.md) | S01–S02 / DET-01–02 | [4 triggers](IR-01/alerts.md) | [WS01 Security events](IR-01/security-events.md); DC01 scheduled results only | [Queries and replays](IR-01/queries.md) |
| [IR-02](../../incident-reports/IR-02.md) | S03–S04 / DET-03–05 | [5 triggers](IR-02/alerts.md) | Sysmon and task Security source records unavailable to the role | [Queries and replays](IR-02/queries.md) |
| [IR-03](../../incident-reports/IR-03.md) | S05 / DET-06–07 | [2 triggers](IR-03/alerts.md) | [WS01 account, group and cleanup records](IR-03/security-events.md) | [Queries and replays](IR-03/queries.md) |
| [IR-04](../../incident-reports/IR-04.md) | S06–S08 / DET-08–12 | [12 triggers](IR-04/alerts.md) | SSH, firewall and EVE source records unavailable to the role | [Queries and replays](IR-04/queries.md) |

## Search visibility

The authenticated role allowed only index `windows`. Its configured search filter was `index::windows AND host::ws01 AND sourcetype::XmlWinEventLog AND source::XmlWinEventLog:Security`. The role context and filter were confirmed with read-only Splunk requests. A bounded search from `2026-12-19T16:15:00.000Z` to `2026-12-20T09:20:00.000Z` (manual SID `1797759040.800`) returned one source grouping with 351 events: `windows / ws01 / XmlWinEventLog / XmlWinEventLog:Security`.

```spl
index=*
| stats count min(_time) AS first max(_time) AS last BY index sourcetype source host
| sort 0 index host source
```

The retained scheduled results span more sources than the analyst's direct search permissions. Those results establish what an original alert job returned, not that the investigator had access to raw telemetry from all hosts. A zero from a restricted manual search does not invalidate a scheduled trigger. Some per-result jobs report more job results than retained rows returned; both counts are documented.

## Evidence handling

The final review is tracked in the [QA matrix](final-qa.md). The [source-event export guide](source-export-qa.md) records blocked source attempts, exact UTC bounds and export-safe SPL. The [DET-02 and DET-09 regression evidence](detection-regression.md) separates original job verification, manual replays and synthetic tests.

Trigger time, event time and search bounds are recorded separately in UTC. Source-event files are allowlisted projections of indexed events, not full raw XML. Alert files omit encoded payload bytes and redact non-lab firewall source addresses. No credentials, tokens, cookies, full task XML or screenshots were saved. Search job SIDs and Windows account SIDs are included as evidence identifiers, not authentication tokens. The S09–S13 material is unchanged and outside this index.
