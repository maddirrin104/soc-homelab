# S01 — Multiple Failed Windows Logons

## 2. Objective

Verify that the third Security 4625 for one test identity, source address and authenticating host crosses the rolling five-minute threshold.

## 3. Target detection rules

[DET-01 SPL](../detections/windows/DET-01.spl) and [rule metadata](../rules/DET-01.md).

## 4. MITRE ATT&CK mapping

T1110.001 — Password Guessing as detection context. The test uses one intentionally incorrect value against a designated account; a match does not establish malicious intent.

## 5. Source and target assets

Prefer Kali (192.168.1.103) to WS01 (10.10.20.3), or DC01 (10.10.20.2) if DC01 has the already-approved test resource. For the plan's fallback, use a legitimate WS01 console session to the existing DC01 resource; source 10.10.20.3 is expected only if observed. Splunk is 192.168.1.101.

## 6. Prerequisites

One pre-existing dedicated test account and an authorized authentication service that emits 4625 with a usable source address. The examples use SMB only if verified: confirm an existing lab test share, the allowed auth method, audit failure policy on the recording system and Windows Security forwarding. Do not enable a service or relax protocol policy for this test.

## 7. Required tools

Kali Bash and smbclient for the confirmed SMB path; alternatively PowerShell and net.exe from WS01. Windows Event Viewer and Splunk Search are used for verification.

## 8. Pre-flight checks

- Verify Kali's approved route via OPNsense, or the plan's WS01-to-DC01 fallback. Confirm the selected IP, resource and actual event-recording host. Verify effective lockout threshold, reset interval and current failed-attempt allowance with the lab administrator. If three deliberate failures (plus any observed background failures) are not permissible, mark the positive case BLOCKED.
- In Event Viewer, confirm **Security > 4625** is visible on the system that records authentication. On that Windows host / PowerShell, inspect the effective auditing snapshot; expect failure auditing for the applicable Logon subcategory.

~~~powershell
auditpol.exe /get /category:*
~~~

- Use a clean five-minute baseline for the tuple and ensure no pre-existing client connection or cached session will satisfy authentication. If an approved SMB path cannot generate the required 4625, stop rather than enabling SMB or changing authentication policy. An interactive console event without usable source is not a replacement.

## 9. Attack simulation procedure

**Kali / Bash, only after SMB is confirmed.** Opens one test connection without listing or changing files. At the client's password prompt, enter an intentionally incorrect non-secret value. Run the block once per intended observation, not in a loop. A real credential failure should yield one corresponding 4625; transport errors and multiple retries are not equivalent. Verify the first attempt before counting another.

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

**WS01 / PowerShell, alternate if Kali cannot use the verified service but WS01 can.** Uses the pre-existing DC01 share from the legitimate WS01 console session. Expect credential failure and a 4625. Connection reuse, access denied after successful authentication, or no password prompt invalidates the attempt.

~~~powershell
$share = Read-Host 'Existing lab test share on DC01'
$identity = Read-Host 'Confirmed lab identity in DOMAIN\User form'
$path = "\\10.10.20.2\$share"
net.exe use $path "/user:$identity" '*' '/persistent:no'
~~~

## 10. Expected endpoint telemetry

Security 4625 on the recording host, with event record ID, time, target username/domain, nonempty source IP/address, destination computer and status/substatus. Logon type is diagnostic and not a key or filter in DET-01. Do not substitute Kerberos-only or credential-validation event IDs for 4625.

## 11. Splunk raw event verification queries

**Splunk / SPL.** Use the case's absolute time range including a full five-minute lead-in. Verify one event per intended failure by account, observed address and host; inspect the original event and parsed aliases before scoping by those fields.

~~~spl
index=windows (source="XmlWinEventLog:Security" OR source="WinEventLog:Security") EventCode=4625
| sort 0 +_time
| table _time _indextime index sourcetype source host EventCode _raw
~~~

**Splunk / SPL.** Verify the raw and effective keys using the rule's fallbacks; expect one stable user/source/host tuple across the positive test. Check that Account_Name's second value is the target, not the actor.

~~~spl
index=windows (source="XmlWinEventLog:Security" OR source="WinEventLog:Security") EventCode=4625
| eval account=coalesce(TargetUserName,mvindex(Account_Name,1)), account_domain=coalesce(TargetDomainName,Account_Domain)
| eval src_ip=coalesce(IpAddress,Source_Network_Address,src), dest_host=coalesce(Computer,host), logon_type=tostring(coalesce(LogonType,Logon_Type))
| eval user=if(isnotnull(account_domain) AND account_domain!="" AND account_domain!="-",lower(account_domain)."\\".lower(account),lower(account))
| table _time host Computer EventCode TargetUserName TargetDomainName Account_Name Account_Domain IpAddress Source_Network_Address src account account_domain user src_ip dest_host logon_type Status SubStatus
~~~

## 12. Detection verification

Run the unchanged [DET-01 SPL](../detections/windows/DET-01.spl) in the same absolute range and isolate the test tuple in the results. It sorts ascending by _time, groups by lowercased domain-qualified user (bare lowercase user when domain is absent), src_ip and dest_host, and emits when the rolling 5m count equals 3. Expect one row in the clean positive case: detection_id, detection_name, severity=medium, _time of the threshold crossing, src_ip, dest_host, user, event_count=3, first_seen, last_seen, logon_types and MITRE ID/name.

## 13. Scheduled alert verification

Verify the DET-01 saved alert using the [scheduler and trigger procedure](README.md#scheduled-alert-verification). Proposed: every minute, earliest=-6m, latest=-1m, threshold event in the newest completed minute, suppress 5m by user/src_ip/dest_host. Expect a medium result; compare deployed alert severity separately. The overlap can rediscover the third failure if the deployed search lacks result-time gating or throttling.

The proposed range can clip earlier failures for some threshold-event times. Compare the saved job with a wider manual search as described in [scheduling and telemetry gaps](../docs/simulation-readiness.md#scheduling-and-telemetry-gaps).

## 14. Positive test

With no recent events on the tuple and enough lockout headroom, submit exactly three controlled credential failures within five minutes. Confirm three raw 4625s and one rule row at the third event. Stop if a client attempt unexpectedly produces multiple failures; re-evaluate before resuming.

## 15. Negative test

Use a clean tuple/window and submit two failures. Confirm both 4625s are present and no DET-01 row for the tuple.

## 16. Boundary test

In a fresh window, submit one failure and verify its timestamp. Wait until it is more than five minutes old, then submit two more close together. Include all three in the search range and confirm no match. If testing exactly five minutes separately, record precise _time and the observed boundary behavior rather than estimating with wall-clock time.

## 17. Evidence collection checklist

Save real evidence under **test-results/evidence/S01/**: **test-log.md**, **raw-event.json**, **detection-result.csv**, **triggered-alert.png**, **positive-test.csv**, **negative-test.csv**, and **boundary-test.csv**. Follow the [evidence checklist](README.md#evidence-collection-and-validation-checklist) for timestamps/time zone, observed source and target, test identity, search bounds, SPL revision, result counts, SID and evidence handling. Preserve the three positive event record IDs, the effective tuple, lockout pre-check outcome and the measured first-to-third span.

## 18. PASS/FAIL/BLOCKED criteria

PASS: three cases behave as specified, the positive produces the row and scheduled trigger, and no test connection remains. FAIL: with confirmed telemetry, a verified case misses or matches incorrectly, or the scheduled alert does not fire when it should. BLOCKED: no qualifying service, safe attempt allowance, usable fields, or alert visibility. Unrun is UNTESTED.

## 19. Troubleshooting

- If Windows has no 4625, check the actual authentication endpoint, client response and auditing; if Windows has 4625 but Splunk does not, check forwarding, index and source variants.
- If Splunk has 4625 but no result, inspect target extraction, source values such as a dash, NAT, time and split tuples. The rule does not require a particular logon type.
- If manual Search matches but the scheduled alert does not, compare the job's bounds, actual saved SPL, delay and throttle using the [shared checklist](README.md#scheduled-alert-verification).

## 20. Cleanup and rollback

The Kali client quits without creating a mount. On WS01 / PowerShell, **only if this run created an unexpected successful connection** and it was not present before the test, delete that exact mapping. Then verify it is absent; do not remove other sessions.

~~~powershell
net.exe use $path /delete
net.exe use
~~~

Stop on a lockout and follow the lab administrator's recovery process; do not reset policy or clear audit logs.

## 21. Related incident report

[IR-01](../incident-reports/IR-01.md) — future investigation of S01 and S02; no incident asserted.
