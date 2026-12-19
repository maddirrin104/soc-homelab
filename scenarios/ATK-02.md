# S02 — Successful Windows Logon After Failures

## 2. Objective

Validate correlation of three or more Windows failures with the first successful network or remote-interactive logon for the same identity and connection context.

## 3. Target detection rules

[DET-02 SPL](../detections/windows/DET-02.spl) and [rule metadata](../rules/DET-02.md). A burst inside five minutes can also match [DET-01](../detections/windows/DET-01.spl); log that separately.

## 4. MITRE ATT&CK mapping

T1110.001 — Password Guessing as correlation context. T1078 (Valid Accounts) would require evidence of unauthorized use; a successful planned test does not supply it.

## 5. Source and target assets

Prefer Kali (192.168.1.103) to WS01 (10.10.20.3) or the approved DC01 test resource (10.10.20.2). If Kali cannot use the approved service, use the WS01 console-to-DC01 fallback only if it is verified. Use Splunk at 192.168.1.101.

## 6. Prerequisites

An existing approved Windows service and test account that can produce both 4625 and 4624 on the same recording host, with actual logon type 3 or 10 and a usable source address. These commands cover confirmed SMB (normally type 3), not an assumption that SMB, RDP or WinRM is enabled. Verify effective lockout policy and success/failure Logon auditing before testing.

## 7. Required tools

Kali Bash and smbclient for confirmed SMB, or WS01 PowerShell and net.exe; Event Viewer; Splunk Search and alert history.

## 8. Pre-flight checks

- Verify routing, the pre-existing test share, accepted authentication method and which host records each event. Use the same client, share and identity for both outcomes. Confirm the account's actual domain input format without assuming a deployed domain name.
- Confirm the client will perform fresh authentication for each attempt, not use an existing SMB session, credential cache or alternate login method. Confirm with a one-event calibration in a separate window; one client attempt can produce zero, one or multiple Security events.
- Verify three intentional failures are allowed without a lockout and separate this scenario from S01 by more than ten minutes or use a verified independent tuple. Allow any policy counter reset required for a new case. Ensure no prior matching success in the rolling ten-minute baseline.

## 9. Attack simulation procedure

**Kali / Bash, confirmed SMB only.** Use one invocation per attempt; when prompted, give the intentionally incorrect value for each failure or the valid test credential for the single success. No files are listed or changed. Expected: three genuine credential failures, then a successful tree connection and immediate exit. The Windows events, not the command exit codes alone, establish the sequence.

~~~bash
read -r -p 'Confirmed SMB endpoint IP (10.10.20.3 or 10.10.20.2): ' target
read -r -p 'Existing lab test share: ' share
read -r -p 'Confirmed lab identity in client-supported domain/user form: ' identity
case "$target" in
  10.10.20.3|10.10.20.2)
    smbclient "//$target/$share" -U "$identity" -c 'quit'
    ;;
  *) printf '%s\n' 'Not an approved Windows target.' ;;
esac
~~~

**WS01 / PowerShell, alternate confirmed SMB path to DC01.** Apply the same sequence from the legitimate WS01 session. Do not switch source mid-case. A successful invocation can leave a connection; use the exact cleanup below.

~~~powershell
$share = Read-Host 'Existing lab test share on DC01'
$identity = Read-Host 'Confirmed lab identity in DOMAIN\User form'
$path = "\\10.10.20.2\$share"
net.exe use $path "/user:$identity" '*' '/persistent:no'
~~~

## 10. Expected endpoint telemetry

Three 4625s followed by a 4624, with distinct event times placing all failures before success. Match the raw target account and domain, source address, computer and LogonType. Preserve 4625 status/substatus and the 4624 logon ID if extracted. A success seen on a different authenticating host or in a different logon type does not validate the correlation.

## 11. Splunk raw event verification queries

**Splunk / SPL.** Cover the complete case including a ten-minute lead-in before the success. Inspect event IDs, source feed and raw timestamps. A wider boundary search must include the deliberately out-of-window failures.

~~~spl
index=windows (source="XmlWinEventLog:Security" OR source="WinEventLog:Security") (EventCode=4624 OR EventCode=4625)
| sort 0 +_time
| table _time _indextime index sourcetype source host EventCode _raw
~~~

**Splunk / SPL.** Compare the effective keys for failures and success (the target side, not the Subject actor), raw domain spellings and precision of ordering. The modeled sort places successes ahead of failures that share the same _time.

~~~spl
index=windows (source="XmlWinEventLog:Security" OR source="WinEventLog:Security") (EventCode=4624 OR EventCode=4625)
| eval account=coalesce(TargetUserName,mvindex(Account_Name,1)), account_domain=coalesce(TargetDomainName,Account_Domain)
| eval src_ip=coalesce(IpAddress,Source_Network_Address,src), dest_host=coalesce(Computer,host), logon_type=tostring(coalesce(LogonType,Logon_Type))
| eval user=if(isnotnull(account_domain) AND account_domain!="" AND account_domain!="-",lower(account_domain)."\\".lower(account),lower(account))
| eval is_failure=if(EventCode=4625,1,0)
| sort 0 +_time +is_failure
| table _time EventCode host Computer TargetUserName TargetDomainName Account_Name Account_Domain IpAddress Source_Network_Address src LogonType Logon_Type user src_ip dest_host logon_type TargetLogonId Status SubStatus
~~~

## 12. Detection verification

Run the unchanged [DET-02 SPL](../detections/windows/DET-02.spl). It admits types 3 and 10, then counts failures and successes in a rolling 10m per lowercased domain/account, src_ip, dest_host and logon_type. It requires failures_before_success≥3, successes_in_window=1 and first_seen earlier than the success. Do not assume FQDN and NetBIOS identify one key: the deployed repo code builds user before its late domain cleanup, so different strings form different groups. Even case-insensitive domain matching does not fix whitespace or suffix differences.

Expect one positive row: detection_id, detection_name, severity=high, _time at 4624, src_ip, dest_host, user, logon_type, failures_before_success=3 for exactly three failures, event_count=4, first_seen, last_seen and MITRE ID/name.

## 13. Scheduled alert verification

Verify the DET-02 saved alert separately via the [scheduler and trigger procedure](README.md#scheduled-alert-verification). Proposed: every minute, earliest=-12m, latest=-1m, success in newest completed minute, suppress 10m by user/src_ip/dest_host/logon_type. Expect high result severity; record the actual configured alert severity, SID, search bounds and trigger/action record.

## 14. Positive test

Execute exactly three verified failed authentications on one tuple, then one success using the valid test credential within ten minutes of the first failure. Leave enough time to make _time distinct. Confirm the first eligible 4624 produces one row and a scheduled alert occurrence.

## 15. Negative test

In a clean window with no failures in the prior ten minutes, perform one valid login only. Confirm its 4624 exists for the intended type and tuple, but DET-02 returns no row for it.

## 16. Boundary test

Record three failures on a clean tuple. Wait until even the newest failure is more than ten minutes old, respecting lockout policy, then perform the valid login. Search across all four and expect zero DET-02 rows for the tuple. If a verified alternate logon type or already observed NetBIOS/FQDN mismatch exists, compare those real events in an independent case and confirm the tuples split. Do not create a domain alias or enable a different service to force this edge. A failure sharing _time with the success sorts after it; do not count that as an earlier failure.

## 17. Evidence collection checklist

Save real evidence under **test-results/evidence/S02/**: **test-log.md**, **raw-event.json**, **detection-result.csv**, **triggered-alert.png**, **positive-test.csv**, **negative-test.csv**, and **boundary-test.csv**. Follow the [evidence checklist](README.md#evidence-collection-and-validation-checklist) for timestamps/time zone, observed source and target, test identity, search bounds, SPL revision, result counts, SID and evidence handling. Save the four positive event IDs, per-event raw domain and normalized user, effective logon type, and the observed first-failure-to-success span.

## 18. PASS/FAIL/BLOCKED criteria

PASS: positive correlation and scheduled trigger are documented, the negative and boundary cases exclude the intended success, and cleanup is verified. FAIL: confirmed prerequisites and raw events contradict expected filtering/correlation or eligible alert delivery. BLOCKED: the chosen path cannot provide both events with the same usable eligible tuple, safe attempt allowance is insufficient, or required scheduler/alert evidence cannot be accessed. Unrun is UNTESTED.

## 19. Troubleshooting

- No pair in raw: confirm success and failure audit policy, actual recording host, client authentication mode, share authorization and forwarding.
- Raw pair but no result: inspect _time order, prior successes, EventCode/source, NAT/source IP and host aliases, logon type and user/domain differences. See the [readiness finding](../docs/simulation-readiness.md#rule-level-findings).
- Manual result but no alert: inspect saved-search time bounds, result gating, late indexing, owner and throttle via the [scheduler checklist](README.md#scheduled-alert-verification).

## 20. Cleanup and rollback

The Kali client exits with no persistent mapping. From WS01 / PowerShell, remove only the successful mapping created by this case and confirm it is absent before any later case. Never delete a connection that existed beforehand.

~~~powershell
net.exe use $path /delete
net.exe use
~~~

Keep the approved pre-existing account and audit logs unchanged. Have the lab administrator handle any lockout according to existing practice.

## 21. Related incident report

[IR-01](../incident-reports/IR-01.md) — future Windows authentication investigation; no compromise inferred.
