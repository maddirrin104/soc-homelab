# Source-event export and verification

The role was rechecked via the Splunk authentication context and authorization role endpoints. It still permits only `index::windows AND host::ws01 AND sourcetype::XmlWinEventLog AND source::XmlWinEventLog:Security`. Ten bounded, read-only source and session pivots completed with zero visible rows. **BLOCKED** means the evidence was out of the authorized search scope, not that the events did not occur. An earlier and a refined set of DC01 searches both returned zero.

Run the exact searches below in **Search & Reporting** using an account already authorized for the respective data. All bounds are UTC, inclusive earliest and exclusive latest. Set the time picker to these absolute bounds (convert from UTC if the UI displays local time). The SPL ends in an allowlisted projection; export the **Statistics** table as CSV and retain the absolute bounds, new SID, result count, and `index`, `sourcetype`, `source` and `host` columns. Where emitting metadata is unknown, the query uses the verified index/window plus known channel or event identity and returns metadata without guessing a restrictive type. Review for sensitive values before sharing; do not export full task XML, unredacted command lines, SSH fingerprints, URI query strings, headers or payloads.

## Confirmed WS01 source controls

These are manual searches of **indexed Security events**, not replay outputs or scheduled alert rows. They reselected the event record IDs in the already saved evidence. All use `windows / XmlWinEventLog / XmlWinEventLog:Security / ws01`.

| Control | UTC bounds | New SID | Verified original evidence |
|---|---|---|---|
| WS01-13 | 2026-12-13T16:08:00Z to 2026-12-13T16:09:00Z | `1797759964.1155` | 6 matching event IDs; [EV-IR01-05](IR-01/security-events.md#ev-ir01-05) |
| WS01-14 | 2026-12-14T15:02:00Z to 2026-12-14T15:03:00Z | `1797759964.1157` | 17 matching event IDs; [EV-IR01-06](IR-01/security-events.md#ev-ir01-06) |
| WS01-account | 2026-12-20T05:55:00Z to 2026-12-20T06:00:00Z | `1797759964.1161` | 4 matching event IDs; [EV-IR03-03](IR-03/security-events.md#ev-ir03-03) through [EV-IR03-06](IR-03/security-events.md#ev-ir03-06) |

## Missing source requirements

### EV-IR01-07

**DC01 Security authentication and logoff — December 13 — BLOCKED.** Bounds: `2026-12-13T15:58:00Z` to `2026-12-13T16:40:00Z`. Authorized attempt: SID `1797760022.1185`, **DONE; 0 visible rows**. Original alert context: [EV-IR01-01](IR-01/alerts.md#ev-ir01-01), [EV-IR01-02](IR-01/alerts.md#ev-ir01-02).

`windows`; an XML Security `source` is confirmed by the original DET-02 SPL; `XmlWinEventLog` is the expected `sourcetype` (seen on WS01 but not directly verified on DC01). Detect the host using the retained `Computer=dc01.mini.lab` or event-host values `dc01` and `dc01.mini.lab`; the raw Splunk host value is not established.

```spl
index=windows (source="XmlWinEventLog:Security" OR source="WinEventLog:Security") (host="dc01" OR host="dc01.mini.lab" OR Computer="dc01.mini.lab") (EventCode=4624 OR EventCode=4625 OR EventCode=4634 OR EventCode=4647)
| eval account=coalesce(TargetUserName,mvindex(Account_Name,1),SubjectUserName), user_domain=coalesce(TargetDomainName,Account_Domain,SubjectDomainName), source_ip=coalesce(IpAddress,Source_Network_Address,src), node=coalesce(Computer,host), logon_type=tostring(coalesce(LogonType,Logon_Type))
| eval join_id=lower(coalesce(TargetLogonId,SubjectLogonId)), source_match=if(source_ip="192.168.1.103" AND lower(account)="administrator" AND in(lower(user_domain),"mini.lab","minilab") AND logon_type="3" AND (EventCode=4624 OR EventCode=4625),1,0)
| eventstats max(eval(if(EventCode=4624 AND source_match=1 AND join_id!="0x0",1,0))) AS linked_session BY node join_id
| where source_match=1 OR ((EventCode=4634 OR EventCode=4647) AND linked_session=1)
| sort 0 +_time +EventRecordID
| table _time _indextime index sourcetype source host Computer EventCode EventRecordID RecordNumber account user_domain source_ip logon_type AuthenticationPackageName Status SubStatus join_id
```

### EV-IR01-08

**DC01 Security authentication and logoff — December 14 — BLOCKED.** Bounds: `2026-12-14T14:52:00Z` to `2026-12-14T15:35:00Z`. Authorized attempt: SID `1797760022.1186`, **DONE; 0 visible rows**. Original alert context: [EV-IR01-03](IR-01/alerts.md#ev-ir01-03), [EV-IR01-04](IR-01/alerts.md#ev-ir01-04).

Same index, source and host qualifiers as the December 13 query.

```spl
index=windows (source="XmlWinEventLog:Security" OR source="WinEventLog:Security") (host="dc01" OR host="dc01.mini.lab" OR Computer="dc01.mini.lab") (EventCode=4624 OR EventCode=4625 OR EventCode=4634 OR EventCode=4647)
| eval account=coalesce(TargetUserName,mvindex(Account_Name,1),SubjectUserName), user_domain=coalesce(TargetDomainName,Account_Domain,SubjectDomainName), source_ip=coalesce(IpAddress,Source_Network_Address,src), node=coalesce(Computer,host), logon_type=tostring(coalesce(LogonType,Logon_Type))
| eval join_id=lower(coalesce(TargetLogonId,SubjectLogonId)), source_match=if(source_ip="192.168.1.103" AND lower(account)="administrator" AND in(lower(user_domain),"mini.lab","minilab") AND logon_type="3" AND (EventCode=4624 OR EventCode=4625),1,0)
| eventstats max(eval(if(EventCode=4624 AND source_match=1 AND join_id!="0x0",1,0))) AS linked_session BY node join_id
| where source_match=1 OR ((EventCode=4634 OR EventCode=4647) AND linked_session=1)
| sort 0 +_time +EventRecordID
| table _time _indextime index sourcetype source host Computer EventCode EventRecordID RecordNumber account user_domain source_ip logon_type AuthenticationPackageName Status SubStatus join_id
```

### EV-IR02-06

**Sysmon process starts — BLOCKED.** Bounds: `2026-12-19T16:28:00Z` to `2026-12-19T16:31:00Z`. Authorized attempt: SID `1797759964.1160`, **DONE; 0 visible rows**. Original alert context: [EV-IR02-01](IR-02/alerts.md#ev-ir02-01) through [EV-IR02-04](IR-02/alerts.md#ev-ir02-04).

`windows`; Sysmon Operational channel with XML or classic source spelling. Retained results identify Splunk hosts `ws01` and `dc01`; long-form host/computer aliases are accepted. Actual `sourcetype` is unavailable; identify it from returned metadata instead of imposing an assumed type.

```spl
index=windows (source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" OR source="WinEventLog:Microsoft-Windows-Sysmon/Operational") (host="ws01" OR host="ws01.mini.lab" OR host="dc01" OR host="dc01.mini.lab" OR Computer="ws01.mini.lab" OR Computer="dc01.mini.lab") EventCode=1
| where in(lower(ProcessGuid),"{7270971b-b0c2-6b26-5ddf-000000002300}","{7270971b-b0fa-6b26-69df-000000002300}","{7270971b-b0fd-6b26-6adf-000000002300}","{678da09f-b132-6b26-1a8a-030000001900}","{678da09f-b13a-6b26-218a-030000001900}","{678da09f-b13e-6b26-228a-030000001900}")
| eval has_encoded_arg=if(match(CommandLine,"(?i)[-/](encodedcommand|enc|ec|e)[[:space:]]"),"yes","no"), fixture_child_marker=if(like(CommandLine,"%SOCLAB_S03_CHILD%"),"SOCLAB_S03_CHILD",null())
| sort 0 +_time
| table _time _indextime index sourcetype source host Computer EventCode EventRecordID RecordNumber UtcTime User Image ParentImage ProcessId ParentProcessId ProcessGuid ParentProcessGuid has_encoded_arg fixture_child_marker
```

### EV-IR02-07

**DC01 task lifetime — Security — BLOCKED.** Bounds: `2026-12-20T05:43:00Z` to `2026-12-20T09:45:00Z`. Authorized attempt: SID `1797760023.1187`, **DONE; 0 visible rows**. Original alert context: [EV-IR02-05](IR-02/alerts.md#ev-ir02-05).

`windows`; Security channel with XML or classic source spelling; `Computer=dc01.mini.lab` in the retained row, with `dc01` also tried as the event host. The exact sourcetype is not retained; `XmlWinEventLog` is the expected XML type.

```spl
index=windows (source="XmlWinEventLog:Security" OR source="WinEventLog:Security") (host="dc01" OR host="dc01.mini.lab" OR Computer="dc01.mini.lab") (EventCode=4698 OR EventCode=4699 OR EventCode=4700 OR EventCode=4701 OR EventCode=4702) "SOCLAB_S04_20261220124404"
| eval task_name=coalesce(TaskName,Task_Name)
| rex field=TaskContent "(?s)<Command>(?<task_image>[^<]+)</Command>"
| eval uses_encoded_arg=if(match(TaskContent,"(?i)[-/](encodedcommand|enc|ec|e)[[:space:]]"),"yes",null())
| sort 0 +_time +EventRecordID
| table _time _indextime index sourcetype source host Computer EventCode EventRecordID RecordNumber task_name task_image uses_encoded_arg SubjectUserName SubjectDomainName SubjectLogonId ClientProcessId ParentProcessId
```

### EV-IR02-08

**DC01 task lifetime — Task Scheduler Operational — BLOCKED.** Bounds: `2026-12-20T05:43:00Z` to `2026-12-20T09:45:00Z`. Authorized attempt: SID `1797760023.1188`, **DONE; 0 visible rows**. Original alert context: [EV-IR02-05](IR-02/alerts.md#ev-ir02-05).

`windows` is the candidate Windows index; neither ingestion into this index nor the Task Scheduler Operational sourcetype is verified. The query tries the XML and classic channel source names and both DC01 host forms. Expand the end time if cleanup occurred after the stated cutoff. A result with no task execution records would be bounded absence, not proof of nonexecution.

```spl
index=windows (source="XmlWinEventLog:Microsoft-Windows-TaskScheduler/Operational" OR source="WinEventLog:Microsoft-Windows-TaskScheduler/Operational") (host="dc01" OR host="dc01.mini.lab" OR Computer="dc01.mini.lab") (EventCode=100 OR EventCode=101 OR EventCode=102 OR EventCode=106 OR EventCode=107 OR EventCode=129 OR EventCode=140 OR EventCode=141 OR EventCode=200 OR EventCode=201 OR EventCode=203) "SOCLAB_S04_20261220124404"
| sort 0 +_time +EventRecordID
| table _time _indextime index sourcetype source host Computer EventCode EventRecordID RecordNumber TaskName TaskInstanceId InstanceId UserContext ResultCode
```

### EV-IR04-13

**sshd authentication — BLOCKED.** Bounds: `2026-12-20T05:51:00Z` to `2026-12-20T06:13:00Z`. Authorized attempt: SID `1797759964.1159`, **DONE; 0 visible rows**. Original alert context: [EV-IR04-02](IR-04/alerts.md#ev-ir04-02), [EV-IR04-06](IR-04/alerts.md#ev-ir04-06).

`linux`, `host=dmz`, source text `sshd`; the originating `source` and `sourcetype` are not retained. Do not assume a journald or auth.log sourcetype. The two scheduled DET-09 windows meet at 06:02 UTC; this query covers both.

```spl
index=linux host="dmz" sshd ("Failed password for" OR "Accepted password for" OR "Accepted publickey for")
| rex field=_raw "(?<auth_result>Failed|Accepted) (?<auth_method>password|publickey) for (?:invalid user )?(?<account>[^[:space:]]+) from (?<source_ip>[0-9A-Fa-f:.]+) port (?<source_port>[0-9]+)"
| where source_ip="192.168.1.103" AND in(account,"root","testuser")
| sort 0 +_time
| table _time _indextime index sourcetype source host _cd account auth_result auth_method source_ip source_port
```

### EV-IR04-14

**OPNsense filterlog — BLOCKED.** Bounds: `2026-12-20T06:30:00Z` to `2026-12-20T06:35:00Z`. Authorized attempt: SID `1797759964.1162`, **DONE; 0 visible rows**. Original alert context: [EV-IR04-07](IR-04/alerts.md#ev-ir04-07).

`firewall`, source text `filterlog`, observed flow `192.168.1.103` → `10.10.10.2`. Retained interfaces are `vtnet0` and `vtnet1`. Neither emitting Splunk `host` nor `sourcetype` is retained; the destination is not the sender. The projection preserves both interfaces and all qualifying records for count reconciliation.

```spl
index=firewall filterlog
| rex field=_raw "filterlog[^:]*:[[:space:]]*(?:[^,]*,){4}(?<opn_interface>[^,]+),[^,]*,(?<opn_action>[^,]+),(?<opn_direction>[^,]+),4,(?:[^,]*,){7}(?<opn_proto>tcp|udp),[^,]*,(?<opn_src>[^,]+),(?<opn_dest>[^,]+),(?<opn_sport>[0-9]+),(?<opn_dport>[0-9]+)(?:,|$)"
| eval source_ip=coalesce(opn_src,src_ip,src), destination_ip=coalesce(opn_dest,dest_ip,dest), destination_port=tonumber(coalesce(opn_dport,dest_port,dst_port,dport)), firewall_action=lower(coalesce(opn_action,action,pf_action)), iface=coalesce(opn_interface,interface,iface), transport=lower(coalesce(opn_proto,protocol,proto))
| where source_ip="192.168.1.103" AND destination_ip="10.10.10.2" AND transport="tcp" AND in(firewall_action,"pass","block","reject") AND isnotnull(iface) AND destination_port>=1 AND destination_port<=65535
| sort 0 +_time
| table _time _indextime index sourcetype source host _cd source_ip destination_ip opn_sport destination_port firewall_action iface opn_direction transport
```

### EV-IR04-15

**Suricata EVE alert — BLOCKED.** Bounds: `2026-12-20T07:46:00Z` to `2026-12-20T07:47:00Z`. Authorized attempt: SID `1797759964.1164`, **DONE; 0 visible rows**. Original alert context: [EV-IR04-10](IR-04/alerts.md#ev-ir04-10).

`idps`, EVE type `alert`, TCP/80 lab tuple, signature ID `1000001`. DET-11 did not constrain `sourcetype`; `suricata` is the EVE HTTP type observed in the deployed HTTP predicate, not proof of the alert event's type. The sensor/Splunk host and actual alert sourcetype must be read from returned metadata. A recorded signature revision is not a substitute for the active rule definition.

```spl
index=idps
| rex field=_raw "(?<eve_json>\{[^\r\n]*\})"
| spath input=eve_json
| eval uri_path=lower(urldecode(replace(mvindex(split('http.url',"?"),0),"(?i)^https?://[^/]+","")))
| where src_ip="192.168.1.103" AND dest_ip="10.10.10.2" AND dest_port=80
| where event_type="alert" AND tonumber('alert.signature_id')=1000001
| sort 0 +_time
| table _time _indextime timestamp index sourcetype source host _cd event_type flow_id tx_id in_iface src_ip src_port dest_ip dest_port alert.signature_id alert.rev alert.signature alert.action http.http_method http.hostname http.status uri_path
```

### EV-IR04-16

**Suricata EVE HTTP transactions — BLOCKED.** Bounds: `2026-12-20T09:05:00Z` to `2026-12-20T09:10:00Z`. Authorized attempt: SID `1797759964.1153`, **DONE; 0 visible rows**. Original alert context: [EV-IR04-12](IR-04/alerts.md#ev-ir04-12).

`idps`, `sourcetype=suricata` confirmed by the deployed DET-12 search, EVE type `http`, and HTTP Host header `10.10.10.2`. The Host header and destination are not the emitting Splunk `host`; that value is not retained. This is EVE HTTP telemetry, not an independent web server access log.

```spl
index=idps sourcetype=suricata
| rex field=_raw "(?<eve_json>\{[^\r\n]*\})"
| spath input=eve_json
| eval uri_path=lower(urldecode(replace(mvindex(split('http.url',"?"),0),"(?i)^https?://[^/]+","")))
| where src_ip="192.168.1.103" AND dest_ip="10.10.10.2" AND dest_port=80
| where event_type="http" AND in(uri_path,"/admin/soclab-alpha","/admin/soclab-beta")
| sort 0 +_time
| table _time _indextime timestamp index sourcetype source host _cd event_type flow_id tx_id in_iface src_ip src_port dest_ip dest_port alert.signature_id alert.rev alert.signature alert.action http.http_method http.hostname http.status uri_path
```

### EV-IR04-17

**SSH session follow-up — BLOCKED.** Bounds: `2026-12-20T06:00:00Z` to `2026-12-20T09:45:00Z`. Authorized attempt: SID `1797760347.1293`, **DONE; 0 visible rows**. Original context: [first accepted root password](IR-04/alerts.md#ev-ir04-02) and [second accepted root password](IR-04/alerts.md#ev-ir04-06).

This uses the known SSH index and host. It links authentication to PAM session events only when the same sshd PID is visible. Some logging formats or child-process arrangements may omit that link; absence from the projection does not establish that a session did or did not end. Use endpoint session or audit records if PID correlation is unavailable.

```spl
index=linux host="dmz" sshd ("Accepted password for root from 192.168.1.103" OR "session opened for user root" OR "session closed for user root")
| rex field=_raw "sshd(?:-session)?\[(?<process_id>[0-9]+)\]"
| rex field=_raw "session (?<pam_action>opened|closed) for user (?<pam_account>[^[:space:](]+)"
| eval is_accept=if(like(_raw,"%Accepted password for root from 192.168.1.103%"),1,0)
| eventstats max(is_accept) AS matched_process BY host process_id
| where is_accept=1 OR (pam_account="root" AND isnotnull(pam_action) AND matched_process=1)
| eval session_event=coalesce(pam_action,"accepted_password")
| sort 0 +_time
| table _time _indextime index sourcetype source host _cd process_id session_event
```

### After export

- **DC01 logons:** compare the retained failure counts and successes to projected 4625/4624 records; use the same nonzero logon ID on the same host to link a 4634/4647. Counts within a time range are telemetry counts, not necessarily unique human input attempts.
- **DC01 task:** reconcile Security 4698/4699 with Task Scheduler Operational registration, execution or deletion records; a creation record does not prove execution or persistence.
- **SSH/firewall/EVE:** compare the failure/success counts, firewall interfaces and distinct ports, and the per-transaction HTTP statuses. Do not infer a single chain from a shared IP pair. If an export is empty, supply the new SID and scope; it is not evidence that retention or collection was complete.
