# IR-01 — Splunk queries and job provenance

All searches used the `search` app. Bounds are UTC: inclusive earliest, exclusive latest. Indexed Security projections below were searched as the authenticated analyst and saved without full raw XML. See the [evidence index](../README.md#search-visibility) for the role filter. The raw account-domain field is `mini.lab` on the failure records and `MINILAB` on the success records. The deployed and corrected repository variants normalize those aliases before grouping. The working-tree replay below used the pre-fix variant; see [post-fix historical replays](../detection-regression.md#post-fix-historical-replays) for new SIDs and results. Use original results for DC01; the analyst role cannot corroborate DC01 from source records.

## Original trigger and job provenance

Trigger rows were read in Splunk Web. For each original SID in [alerts.md](alerts.md), search bounds and job result count were read from `GET /services/search/jobs/{sid}`; retained result rows were read from `GET /services/search/v2/jobs/{sid}/results` via Splunk Web. These are read-only retrievals; the 23 original job search texts matched their currently visible saved search text (ignoring the leading search command and line ending differences). The supporting SPL is [DET-01](../../../detections/windows/DET-01.spl), [DET-02](../../../detections/windows/DET-02.spl) except the deployed variant shown below.

| Saved search | Cron | Relative earliest | Relative latest | Tracks triggers |
|---|---|---|---|---|
| DET-01 - Multiple Failed Windows Logons | `* * * * *` | `-7m@m` | `-1m@m` | Yes |
| DET-02 - Successful Windows Logon After Failures | `* * * * *` | `-12m@m` | `-1m@m` | Yes |

## Deployed SPL that differs from the working tree

```spl
index=windows source="XmlWinEventLog:Security"
(EventCode=4624 OR EventCode=4625)
(LogonType=3 OR LogonType=10)
| eval domain=lower(TargetDomainName)
| eval domain=if(domain="minilab","mini.lab",domain)
| eval user=domain."\\".lower(TargetUserName)
| rename IpAddress AS src_ip, Computer AS dest_host, LogonType AS logon_type
| where isnotnull(src_ip) AND src_ip!="" AND src_ip!="-"
| sort 0 +_time +EventRecordID
| streamstats time_window=10m
    count(eval(EventCode=4625)) AS failures_before_success
    min(eval(if(EventCode=4625,_time,null()))) AS first_seen
    BY user src_ip dest_host logon_type
| where EventCode=4624 AND failures_before_success>=3
| eval event_count=failures_before_success+1, last_seen=_time
| eval detection_id="DET-02",
       detection_name="Successful Windows Logon After Failures",
       severity="high",
       mitre_technique_id="T1110.001",
       mitre_technique_name="Password Guessing"
| table detection_id detection_name severity _time src_ip dest_host user logon_type failures_before_success event_count first_seen last_seen mitre_technique_id mitre_technique_name
| sort 0 -_time
```

## Manual detection replays

Manual replays ran as the restricted analyst. Their dispositions apply only to the stated bounds and role and are not triggered alerts. A zero under this role does not establish a missed original match.

| Variant | Earliest (UTC) | Latest (UTC) | Manual SID | Result rows |
|---|---|---|---|---|
| Saved DET-02 SPL | 2026-12-14T14:52:00.000Z | 2026-12-14T15:03:00.000Z | `1797759039.797` | 1 |
| Saved DET-02 SPL | 2026-12-13T15:58:00.000Z | 2026-12-13T16:09:00.000Z | `1797759040.798` | 1 |
| Working-tree SPL DET-01 | 2026-12-14T14:57:00.000Z | 2026-12-14T15:03:00.000Z | `1797758966.757` | 1 |
| Pre-fix working-tree SPL DET-02 | 2026-12-14T14:52:00.000Z | 2026-12-14T15:03:00.000Z | `1797758966.761` | 0 |

## Bounded source pivots

### Security authentication — Dec 13

Bounds: `2026-12-13T15:58:00.000Z` to `2026-12-13T16:09:00.000Z`. SID: `1797758966.755`. Returned rows: **5**.

```spl
index=windows (source="XmlWinEventLog:Security" OR source="WinEventLog:Security") (EventCode=4624 OR EventCode=4625)
| eval target=coalesce(TargetUserName,mvindex(Account_Name,1)), domain=coalesce(TargetDomainName,Account_Domain), src_ip=coalesce(IpAddress,Source_Network_Address,src), dest_host=coalesce(Computer,host), logon_type=coalesce(LogonType,Logon_Type)
| where src_ip="192.168.1.103" AND lower(target)="administrator" AND logon_type="3"
| table _time _indextime index sourcetype source dest_host EventCode EventRecordID RecordNumber target domain src_ip logon_type AuthenticationPackageName LogonProcessName Status SubStatus TargetLogonId
| sort 0 +_time
```

### Security authentication — Dec 14

Bounds: `2026-12-14T14:52:00.000Z` to `2026-12-14T15:03:00.000Z`. SID: `1797758966.758`. Returned rows: **16**.

```spl
index=windows (source="XmlWinEventLog:Security" OR source="WinEventLog:Security") (EventCode=4624 OR EventCode=4625)
| eval target=coalesce(TargetUserName,mvindex(Account_Name,1)), domain=coalesce(TargetDomainName,Account_Domain), src_ip=coalesce(IpAddress,Source_Network_Address,src), dest_host=coalesce(Computer,host), logon_type=coalesce(LogonType,Logon_Type)
| where src_ip="192.168.1.103" AND lower(target)="administrator" AND logon_type="3"
| table _time _indextime index sourcetype source dest_host EventCode EventRecordID RecordNumber target domain src_ip logon_type AuthenticationPackageName LogonProcessName Status SubStatus TargetLogonId
| sort 0 +_time
```

### Session follow-up — Dec 13

Bounds: `2026-12-13T16:08:00.000Z` to `2026-12-13T16:40:00.000Z`. SID: `1797759112.826`. Returned rows: **2**.

```spl
index=windows source="XmlWinEventLog:Security" (EventCode=4624 OR EventCode=4634 OR EventCode=4647) Computer="ws01.mini.lab" (TargetLogonId="0x71d28cf" OR SubjectLogonId="0x71d28cf")
| table _time _indextime index sourcetype source Computer EventCode EventRecordID TargetLogonId SubjectLogonId LogonType
| sort 0 +_time
```

### Session follow-up — Dec 14

Bounds: `2026-12-14T15:02:00.000Z` to `2026-12-14T15:35:00.000Z`. SID: `1797759112.827`. Returned rows: **2**.

```spl
index=windows source="XmlWinEventLog:Security" (EventCode=4624 OR EventCode=4634 OR EventCode=4647) Computer="ws01.mini.lab" (TargetLogonId="0x985a95b" OR SubjectLogonId="0x985a95b")
| table _time _indextime index sourcetype source Computer EventCode EventRecordID TargetLogonId SubjectLogonId LogonType
| sort 0 +_time
```
