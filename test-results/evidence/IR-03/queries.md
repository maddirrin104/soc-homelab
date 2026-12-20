# IR-03 — Splunk queries and job provenance

All searches used the `search` app. Bounds are UTC: inclusive earliest, exclusive latest. Indexed Security projections below were searched as the authenticated analyst and saved without full raw XML. See the [evidence index](../README.md#search-visibility) for the role filter. The identity pivot includes creation, enabling/disabling, group add/remove, deletion and successful logon event IDs. It returned exactly four events for this identity in the checked WS01 time range.

## Original trigger and job provenance

Trigger rows were read in Splunk Web. For each original SID in [alerts.md](alerts.md), search bounds and job result count were read from `GET /services/search/jobs/{sid}`; retained result rows were read from `GET /services/search/v2/jobs/{sid}/results` via Splunk Web. These are read-only retrievals; the 23 original job search texts matched their currently visible saved search text (ignoring the leading search command and line ending differences). The supporting SPL is [DET-06](../../../detections/windows/DET-06.spl), [DET-07](../../../detections/windows/DET-07.spl).

| Saved search | Cron | Relative earliest | Relative latest | Tracks triggers |
|---|---|---|---|---|
| DET-06 - New Local User Account Created | `* * * * *` | `-2m@m` | `-1m@m` | Yes |
| DET-07 - User Added to Local Administrators | `* * * * *` | `-2m@m` | `-1m@m` | Yes |

## Manual detection replays

Manual replays ran as the restricted analyst. Their dispositions apply only to the stated bounds and role and are not triggered alerts. A zero under this role does not establish a missed original match.

| Variant | Earliest (UTC) | Latest (UTC) | Manual SID | Result rows |
|---|---|---|---|---|
| Working-tree SPL DET-06 | 2026-12-20T05:55:00.000Z | 2026-12-20T05:56:00.000Z | `1797758966.759` | 1 |
| Working-tree SPL DET-07 | 2026-12-20T05:56:00.000Z | 2026-12-20T05:57:00.000Z | `1797758967.774` | 1 |

## Bounded source pivots

### Security account, membership, cleanup and logon check

Bounds: `2026-12-20T05:55:00.000Z` to `2026-12-20T09:25:00.000Z`. SID: `1797759112.828`. Returned rows: **4**.

```spl
index=windows (source="XmlWinEventLog:Security" OR source="WinEventLog:Security") (EventCode=4720 OR EventCode=4732 OR EventCode=4733 OR EventCode=4726 OR EventCode=4624 OR EventCode=4722 OR EventCode=4725)
| eval dest_host=coalesce(Computer,host)
| where lower(dest_host)="ws01.mini.lab" AND (TargetSid="S-1-5-21-422755585-2010152219-4089141449-1004" OR MemberSid="S-1-5-21-422755585-2010152219-4089141449-1004" OR TargetUserSid="S-1-5-21-422755585-2010152219-4089141449-1004" OR lower(TargetUserName)="soclab_125554")
| table _time _indextime index sourcetype source dest_host EventCode EventRecordID RecordNumber SubjectUserName SubjectDomainName SubjectUserSid SubjectLogonId TargetUserName TargetDomainName TargetSid TargetUserSid MemberName MemberSid IpAddress LogonType
| sort 0 +_time
```
