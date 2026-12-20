# IR-02 — Splunk queries and job provenance

All searches used the `search` app. Bounds are UTC: inclusive earliest, exclusive latest. Index/source names in these queries are the deployed search predicates; actual source-record index/sourcetype could not be verified independently for this case. See the [evidence index](../README.md#search-visibility) for the role filter. The Sysmon and task pivots returned no source records under this role. GET on the original job events endpoint also returned no source events. Marker text in the alert evidence was decoded as UTF-16LE from the retained job fields, as text only, and was not executed. Encoded bytes and unreviewed command lines/XML are omitted.

## Original trigger and job provenance

Trigger rows were read in Splunk Web. For each original SID in [alerts.md](alerts.md), search bounds and job result count were read from `GET /services/search/jobs/{sid}`; retained result rows were read from `GET /services/search/v2/jobs/{sid}/results` via Splunk Web. These are read-only retrievals; the 23 original job search texts matched their currently visible saved search text (ignoring the leading search command and line ending differences). The supporting SPL is [DET-03](../../../detections/windows/DET-03.spl), [DET-04](../../../detections/windows/DET-04.spl), [DET-05](../../../detections/windows/DET-05.spl).

| Saved search | Cron | Relative earliest | Relative latest | Tracks triggers |
|---|---|---|---|---|
| DET-03 - PowerShell Encoded Command Execution | `* * * * *` | `-2m@m` | `-1m@m` | Yes |
| DET-04 - PowerShell Spawning Command Shell | `* * * * *` | `-15m@m` | `-1m@m` | Yes |
| DET-05 - Suspicious Scheduled Task Creation | `* * * * *` | `-2m@m` | `-1m@m` | Yes |

## Manual detection replays

Manual replays ran as the restricted analyst. Their dispositions apply only to the stated bounds and role and are not triggered alerts. A zero under this role does not establish a missed original match.

| Variant | Earliest (UTC) | Latest (UTC) | Manual SID | Result rows |
|---|---|---|---|---|
| Working-tree SPL DET-03 | 2026-12-19T16:30:00.000Z | 2026-12-19T16:31:00.000Z | `1797758967.772` | 0 |
| Working-tree SPL DET-04 | 2026-12-19T16:17:00.000Z | 2026-12-19T16:31:00.000Z | `1797758967.769` | 0 |
| Working-tree SPL DET-05 | 2026-12-20T05:44:00.000Z | 2026-12-20T05:45:00.000Z | `1797758966.765` | 0 |

## Bounded source pivots

### Sysmon process and parent GUID pivot

Bounds: `2026-12-19T16:28:00.000Z` to `2026-12-19T16:31:00.000Z`. SID: `1797758966.762`. Returned rows: **0**.

```spl
index=windows (source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" OR source="WinEventLog:Microsoft-Windows-Sysmon/Operational") EventCode=1
| where match(coalesce(Image,""),"(?i)(powershell|pwsh|cmd)[.]exe$") OR match(coalesce(ParentImage,""),"(?i)(powershell|pwsh)[.]exe$")
| where in(ProcessGuid,"{678da09f-b13e-6b26-228a-030000001900}","{678da09f-b13a-6b26-218a-030000001900}","{678da09f-b132-6b26-1a8a-030000001900}","{7270971b-b0fd-6b26-6adf-000000002300}","{7270971b-b0fa-6b26-69df-000000002300}","{7270971b-b0c2-6b26-5ddf-000000002300}")
| rex field=CommandLine "(?i)[-/](?:encodedcommand|enc|ec|e)\\s+(?<encoded_arg>[A-Za-z0-9+/=]+)"
| table encoded_arg _time _indextime index sourcetype source host EventCode EventRecordID RecordNumber UtcTime Image CommandLine User ProcessGuid ParentImage ParentCommandLine ParentProcessGuid ProcessId ParentProcessId
| sort 0 +_time
```

### Security task lifecycle pivot

Bounds: `2026-12-20T05:43:00.000Z` to `2026-12-20T09:25:00.000Z`. SID: `1797758966.766`. Returned rows: **0**.

```spl
index=windows (source="XmlWinEventLog:Security" OR source="WinEventLog:Security") (EventCode=4698 OR EventCode=4699 OR EventCode=4700 OR EventCode=4701 OR EventCode=4702)
| eval dest_host=coalesce(Computer,host), task_name=coalesce(TaskName,Task_Name)
| where task_name="\\SOCLAB_S04_20261220124404"
| rex field=TaskContent "(?s)<Command>(?<task_executable>[^<]+)</Command>"
| rex field=TaskContent "(?s)<Arguments>(?<task_arguments>[^<]+)</Arguments>"
| rex field=task_arguments "(?i)[-/](?:encodedcommand|enc|ec|e)\\s+(?<encoded_arg>[A-Za-z0-9+/=]+)"
| table task_executable task_arguments encoded_arg _time _indextime index sourcetype source dest_host EventCode EventRecordID RecordNumber task_name TaskContent SubjectUserName SubjectDomainName SubjectLogonId ClientProcessId ParentProcessId
| sort 0 +_time
```

### Broad Sysmon and task source check

Bounds: `2026-12-19T16:15:00.000Z` to `2026-12-20T05:56:00.000Z`. SID: `1797759040.801`. Returned rows: **0**.

```spl
index=windows (EventCode=1 OR EventCode=4698 OR EventCode=4699)
| stats count BY index sourcetype source host EventCode
```
