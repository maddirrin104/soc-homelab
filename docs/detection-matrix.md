# Detection coverage matrix

The seven-day plan defines this 12-rule scope. SPL paths and behavior below reflect the current files. All statuses are UNTESTED.

| ID | SPL | Source and core condition | Window | Scenario | ATT&CK context | Status |
|---|---|---|---|---|---|---|
| DET-01 | [SPL](../detections/windows/DET-01.spl) | Security 4625; third failure by user/source/host | rolling 5m | S01 | T1110.001 | UNTESTED |
| DET-02 | [SPL](../detections/windows/DET-02.spl) | Security 4625 → first 4624, same user/source/host/logon type | rolling 10m | S02 | T1110.001; T1078 only with context | UNTESTED |
| DET-03 | [SPL](../detections/windows/DET-03.spl) | Sysmon 1; PowerShell encoded argument | event | S03 | T1059.001 | UNTESTED |
| DET-04 | [SPL](../detections/windows/DET-04.spl) | Sysmon 1; PowerShell ProcessGuid = cmd ParentProcessGuid | parent/child lookback | S03 | T1059.001 / T1059.003 | UNTESTED |
| DET-05 | [SPL](../detections/windows/DET-05.spl) | Security 4698; selected task actions only | event | S04 | T1053.005 | UNTESTED |
| DET-06 | [SPL](../detections/windows/DET-06.spl) | Security 4720; target domain equals event host short name | event | S05 | T1136.001 | UNTESTED |
| DET-07 | [SPL](../detections/windows/DET-07.spl) | Security 4732; group SID S-1-5-32-544 | event | S05 | T1098.007 | UNTESTED |
| DET-08 | [SPL](../detections/linux/DET-08.spl) | sshd; third failed password by exact-case user/source/host | rolling 5m | S06 | T1110.001 | UNTESTED |
| DET-09 | [SPL](../detections/linux/DET-09.spl) | sshd; failed passwords → first accepted password/publickey | rolling 10m | S06 | T1110.001; T1078 conditional | UNTESTED |
| DET-10 | [SPL](../detections/network/DET-10.spl) | filterlog; ≥10 distinct TCP destination ports/source/target | fixed 5m | S07 | T1046 | UNTESTED |
| DET-11 | [SPL](../detections/network/DET-11.spl) | EVE alert; candidate custom SID 1000001, synthetic pipeline check | event | S08 | no ATT&CK claim from synthetic marker | UNTESTED |
| DET-12 | [SPL](../detections/network/DET-12.spl) | EVE http; ≥3 sensitive requests, ≥2 paths/source/target | fixed 5m | S08 | T1595.002 contextual | UNTESTED |

T1078 requires evidence of unauthorized use of a valid account. T1595.002 describes probe context and does not mean exploitation. DET-11 is only an IDS pipeline test until the actual signature is confirmed. Thresholds and severity are lab hypotheses.

## Output schema

Where present in source telemetry, each SPL emits detection_id, detection_name, severity, _time, src_ip, dest_ip, dest_host, user, actor, event_count, first_seen, last_seen and mitre_technique_id/name. A column is omitted when the source cannot support it; absent IP, actor or user values are never filled with synthetic placeholders. DET-11 deliberately has no ATT&CK metadata. The actual result field population still needs live verification.

## Scheduled-search proposals

| Rules | Interval | Search lookback | Result selection | Suppression |
|---|---|---|---|---|
| 01, 08 | 1m | 6m | threshold crossing at count 3 | 5m by host/source/user |
| 02, 09 | 1m | 12m, 1m lag | success in newest completed minute | 10m by host/source/user; include logon type or auth method |
| 03, 05, 06, 07, 11 | 1m | 2m, 1m lag | event in newest completed minute | 1h by process/task/account/member key; DET-11 5m |
| 04 | 1m | 15m | child in newest completed minute | 1h by child ProcessGuid |
| 10, 12 | 5m at minute 1, 6, 11, etc. | earliest=-6m, latest=-1m | previous complete 5m bucket | 15m by source/target |

For one-minute event and rolling searches, use earliest=-2m/latest=-1m for event-only rules, earliest=-6m/latest=-1m for DET-01/08, earliest=-12m/latest=-1m for DET-02/09, and earliest=-15m/latest=-1m for DET-04. The correlation searches need history but should alert only on the newest completed minute. A saved-search copy can append, before its final table command, the predicate: | addinfo | where _time>=info_max_time-60 AND _time<info_max_time. DET-10/12 use the completed bucket directly and must run one minute after each five-minute boundary.

These settings require implementation in Splunk and a backfill/late-arrival test. Overlap alone can duplicate alerts, especially DET-01/08 threshold crossings. Do not treat a suppression proposal as an active control.
