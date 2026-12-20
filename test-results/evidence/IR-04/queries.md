# IR-04 — Splunk queries and job provenance

All searches used the `search` app. Bounds are UTC: inclusive earliest, exclusive latest. Index/source names in these queries are the deployed search predicates; actual source-record index/sourcetype could not be verified independently for this case. See the [evidence index](../README.md#search-visibility) for the role filter. No SSH, firewall or EVE raw rows were accessible to the analyst role. Retained scheduled results show the original groupings. The pre-fix working-tree replay below failed with `Cannot set current to false when using a time window.` The [corrected repository replays](../detection-regression.md#post-fix-historical-replays) completed without error but could not access SSH events.

## Original trigger and job provenance

Trigger rows were read in Splunk Web. For each original SID in [alerts.md](alerts.md), search bounds and job result count were read from `GET /services/search/jobs/{sid}`; retained result rows were read from `GET /services/search/v2/jobs/{sid}/results` via Splunk Web. These are read-only retrievals; the 23 original job search texts matched their currently visible saved search text (ignoring the leading search command and line ending differences). The supporting SPL is [DET-08](../../../detections/linux/DET-08.spl), [DET-09](../../../detections/linux/DET-09.spl), [DET-10](../../../detections/network/DET-10.spl), [DET-11](../../../detections/network/DET-11.spl), [DET-12](../../../detections/network/DET-12.spl) except the deployed variant shown below.

| Saved search | Cron | Relative earliest | Relative latest | Tracks triggers |
|---|---|---|---|---|
| DET-08 - Multiple Failed SSH Logins | `* * * * *` | `-7m@m` | `-1m@m` | Yes |
| DET-09 - Successful SSH Login After Failures | `* * * * *` | `-12m@m` | `-1m@m` | Yes |
| DET-10 - Potential Multi-Port Scan | `1-59/5 * * * *` | `-6m@m` | `-1m@m` | Yes |
| DET-11 - Suricata HTTP Probe IDS Alert | `* * * * *` | `-2m@m` | `-1m@m` | Yes |
| DET-12 - Suspicious HTTP Path Probing | `1-59/5 * * * *` | `-6m@m` | `-1m@m` | Yes |

## Deployed SPL that differs from the working tree

```spl
index=linux sshd ("Failed password for" OR "Accepted password for" OR "Accepted publickey for")
| rex field=_raw "(?<auth_result>Failed|Accepted) (?<auth_method>password|publickey) for (?:invalid user )?(?<account>[^[:space:]]+) from (?<src_ip>[0-9A-Fa-f:.]+) port (?<src_port>[0-9]+)"
| where isnotnull(auth_result) AND isnotnull(account) AND isnotnull(src_ip)
| eval user=account, dest_host=host, event_time=_time
| eval is_failure=if(auth_result="Failed" AND auth_method="password",1,0), is_success=if(auth_result="Accepted",1,0)
| sort 0 +_time +is_failure
| streamstats time_window=10m current=t
    sum(is_failure) AS failures_before_success
    sum(is_success) AS successes_before
    min(eval(if(is_failure=1,event_time,null()))) AS first_seen
    BY dest_host src_ip user
| where is_success=1 AND failures_before_success>=3
    AND successes_before=1 AND first_seen<event_time
| eval correlation_type=if(auth_method="password","password_success_after_password_failures","publickey_success_after_password_failures")
| eval severity=if(auth_method="password","high","medium"), event_count=failures_before_success+1, last_seen=event_time
| eval detection_id="DET-09", detection_name="Successful SSH Login After Failures", mitre_technique_id="T1110.001", mitre_technique_name="Password Guessing"
| table detection_id detection_name severity _time src_ip dest_host user auth_method correlation_type failures_before_success event_count first_seen last_seen mitre_technique_id mitre_technique_name
| sort 0 -_time
```

## Manual detection replays

Manual replays ran as the restricted analyst. Their dispositions apply only to the stated bounds and role and are not triggered alerts. A zero under this role does not establish a missed original match.

| Variant | Earliest (UTC) | Latest (UTC) | Manual SID | Result rows |
|---|---|---|---|---|
| Saved DET-09 SPL | 2026-12-20T06:02:00.000Z | 2026-12-20T06:13:00.000Z | `1797759040.799` | 0 |
| Working-tree SPL DET-08 | 2026-12-20T06:05:00.000Z | 2026-12-20T06:11:00.000Z | `1797758967.776` | 0 |
| Pre-fix working-tree SPL DET-09 | 2026-12-20T06:02:00.000Z | 2026-12-20T06:13:00.000Z | `1797758967.775` | SPL error; no valid count |
| Working-tree SPL DET-10 | 2026-12-20T06:30:00.000Z | 2026-12-20T06:35:00.000Z | `1797758967.773` | 0 |
| Working-tree SPL DET-11 | 2026-12-20T07:46:00.000Z | 2026-12-20T07:47:00.000Z | `1797758967.768` | 0 |
| Working-tree SPL DET-12 | 2026-12-20T09:05:00.000Z | 2026-12-20T09:10:00.000Z | `1797758966.763` | 0 |

## Bounded source pivots

### sshd authentication pivot

Bounds: `2026-12-20T05:51:00.000Z` to `2026-12-20T06:13:00.000Z`. SID: `1797758966.756`. Returned rows: **0**.

```spl
index=linux sshd ("Failed password for" OR "Accepted password for" OR "Accepted publickey for")
| rex field=_raw "(?<auth_result>Failed|Accepted) (?<auth_method>password|publickey) for (?:invalid user )?(?<user>[^[:space:]]+) from (?<src_ip>[0-9A-Fa-f:.]+) port (?<src_port>[0-9]+)"
| where isnotnull(auth_result)
| where src_ip="192.168.1.103" AND host="dmz" AND in(user,"root","testuser")
| table _cd _time _indextime index sourcetype source host auth_result auth_method user src_ip src_port
| sort 0 +_time
```

### Firewall rollup by action and interface

Bounds: `2026-12-20T06:30:00.000Z` to `2026-12-20T06:35:00.000Z`. SID: `1797758966.760`. Returned rows: **0**.

```spl
index=firewall filterlog
| rex field=_raw "filterlog[^:]*:[[:space:]]*(?:[^,]*,){4}(?<opn_interface>[^,]+),[^,]*,(?<opn_action>[^,]+),(?<opn_direction>[^,]+),4,(?:[^,]*,){7}(?<opn_proto>tcp|udp),[^,]*,(?<opn_src>[^,]+),(?<opn_dest>[^,]+),(?<opn_sport>[0-9]+),(?<opn_dport>[0-9]+)(?:,|$)"
| eval src_ip=coalesce(opn_src,src_ip,src), dest_ip=coalesce(opn_dest,dest_ip,dest), destination_port=tonumber(coalesce(opn_dport,dest_port,dst_port,dport)), action=coalesce(opn_action,action,pf_action), iface=coalesce(opn_interface,interface,iface), transport=coalesce(opn_proto,protocol,proto)
| where src_ip="192.168.1.103" AND dest_ip="10.10.10.2" AND transport="tcp" AND in(action,"pass","block","reject") AND isnotnull(iface) AND destination_port>=1 AND destination_port<=65535
| stats count AS packets dc(destination_port) AS distinct_ports min(_time) AS first max(_time) AS last values(source) AS source values(destination_port) AS ports BY index sourcetype host action iface
| eval port_sample=mvindex(ports,0,9)
| fields - ports
```

### Firewall packet sample by action and interface

Bounds: `2026-12-20T06:30:00.000Z` to `2026-12-20T06:35:00.000Z`. SID: `1797758966.764`. Returned rows: **0**.

```spl
index=firewall filterlog
| rex field=_raw "filterlog[^:]*:[[:space:]]*(?:[^,]*,){4}(?<opn_interface>[^,]+),[^,]*,(?<opn_action>[^,]+),(?<opn_direction>[^,]+),4,(?:[^,]*,){7}(?<opn_proto>tcp|udp),[^,]*,(?<opn_src>[^,]+),(?<opn_dest>[^,]+),(?<opn_sport>[0-9]+),(?<opn_dport>[0-9]+)(?:,|$)"
| eval src_ip=coalesce(opn_src,src_ip,src), dest_ip=coalesce(opn_dest,dest_ip,dest), destination_port=tonumber(coalesce(opn_dport,dest_port,dst_port,dport)), action=coalesce(opn_action,action,pf_action), iface=coalesce(opn_interface,interface,iface), transport=coalesce(opn_proto,protocol,proto)
| where src_ip="192.168.1.103" AND dest_ip="10.10.10.2" AND transport="tcp" AND in(action,"pass","block","reject") AND isnotnull(iface) AND destination_port>=1 AND destination_port<=65535
| table _cd _time _indextime index sourcetype source host src_ip dest_ip opn_sport destination_port action iface opn_direction transport
| sort 0 +_time
| dedup action iface
| head 10
```

### EVE synthetic marker pivot

Bounds: `2026-12-20T07:46:00.000Z` to `2026-12-20T07:47:00.000Z`. SID: `1797758966.767`. Returned rows: **0**.

```spl
index=idps
| rex field=_raw "(?<eve_json>\{[^\r\n]*\})"
| spath input=eve_json
| where event_type="alert" OR event_type="http"
| eval uri_path=mvindex(split('http.url',"?"),0)
| where src_ip="192.168.1.103" AND dest_ip="10.10.10.2" AND (in(uri_path,"/admin/soclab-alpha","/admin/soclab-beta","/soclab-ids-1000001") OR tonumber('alert.signature_id')=1000001)
| table _cd _time _indextime timestamp index sourcetype source host event_type flow_id tx_id in_iface src_ip src_port dest_ip dest_port app_proto alert.signature_id alert.rev alert.signature alert.action http.http_method uri_path http.hostname http.status
| sort 0 +_time
```

### EVE HTTP transaction pivot

Bounds: `2026-12-20T09:05:00.000Z` to `2026-12-20T09:10:00.000Z`. SID: `1797758967.771`. Returned rows: **0**.

```spl
index=idps
| rex field=_raw "(?<eve_json>\{[^\r\n]*\})"
| spath input=eve_json
| where event_type="alert" OR event_type="http"
| eval uri_path=mvindex(split('http.url',"?"),0)
| where src_ip="192.168.1.103" AND dest_ip="10.10.10.2" AND (in(uri_path,"/admin/soclab-alpha","/admin/soclab-beta","/soclab-ids-1000001") OR tonumber('alert.signature_id')=1000001)
| table _cd _time _indextime timestamp index sourcetype source host event_type flow_id tx_id in_iface src_ip src_port dest_ip dest_port app_proto alert.signature_id alert.rev alert.signature alert.action http.http_method uri_path http.hostname http.status
| sort 0 +_time
```
