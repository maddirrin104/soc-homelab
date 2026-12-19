# S03 — Encoded PowerShell and Command Shell Execution

## 2. Objective

Verify two independent signals: an encoded PowerShell command line and a PowerShell-to-cmd process relationship corroborated by two Sysmon events.

## 3. Target detection rules

[DET-03 SPL](../detections/windows/DET-03.spl) ([metadata](../rules/DET-03.md)) and [DET-04 SPL](../detections/windows/DET-04.spl) ([metadata](../rules/DET-04.md)).

## 4. MITRE ATT&CK mapping

T1059.001 — PowerShell; T1059.003 — Windows Command Shell. These tests only print markers.

## 5. Source and target assets

An existing legitimate session on WS01 (10.10.20.3) is both source and target. Use the local console rather than assuming Kali can execute remote commands. Splunk is 192.168.1.101.

## 6. Prerequisites

Windows PowerShell, cmd.exe and Sysmon process-create auditing and forwarding on WS01, including command lines and GUIDs. Security 4688 is not a fallback in current SPL.

## 7. Required tools

WS01 PowerShell, cmd.exe and Event Viewer; Splunk Search and alert history.

## 8. Pre-flight checks

With an existing benign process event, verify the Sysmon source, Splunk host, _time, CommandLine and both GUID fields. For lineage, use a fresh parent so its event cannot predate the intended lookback. Reserve scheduled execution windows before starting.

## 9. Attack simulation procedure

**WS01 / PowerShell.** Encodes only the literal output command as UTF-16LE and passes it to a fresh PowerShell. Expect SOCLAB_S03_ENCODED once; no files are written and no child cmd.exe is started.

~~~powershell
$payload = "Write-Output 'SOCLAB_S03_ENCODED'"
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($payload))
powershell.exe -NoProfile -EncodedCommand $encoded
~~~

**WS01 / PowerShell.** Starts a fresh, non-encoded PowerShell parent, separates the event times and invokes cmd without AutoRun to print a marker. Expect both process events and SOCLAB_S03_CHILD.

~~~powershell
powershell.exe -NoProfile -Command 'Start-Sleep -Seconds 3; cmd.exe /d /c echo SOCLAB_S03_CHILD'
~~~

## 10. Expected endpoint telemetry

Sysmon Operational Event ID 1 for the encoded PowerShell, the fresh non-encoded PowerShell, and the cmd.exe child. Inspect Image, CommandLine, User, ParentImage, ProcessGuid and ParentProcessGuid. The child ParentProcessGuid must resolve to the fresh parent's ProcessGuid on the same Splunk host. Their ordering is parent at or before child.

## 11. Splunk raw event verification queries

**Splunk / SPL.** Use an absolute test range including both parent and child (include the full preceding lookback when comparing a scheduled run). Verify the original process events and source variant.

~~~spl
index=windows (source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" OR source="WinEventLog:Microsoft-Windows-Sysmon/Operational") EventCode=1
| sort 0 +_time
| table _time _indextime index sourcetype source host EventCode _raw
~~~

**Splunk / SPL.** Replace the observed host. Keep the parent row even when its command line does not contain the same marker format; compare its ProcessGuid to the child's ParentProcessGuid ignoring case.

~~~spl
index=windows (source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" OR source="WinEventLog:Microsoft-Windows-Sysmon/Operational") EventCode=1 host="<OBSERVED_WS01_SPLUNK_HOST>"
| where like(lower(Image),"%powershell.exe") OR like(lower(Image),"%pwsh.exe") OR like(lower(Image),"%cmd.exe")
| sort 0 +_time
| table _time UtcTime host User Image CommandLine ParentImage ParentCommandLine ProcessGuid ParentProcessGuid
~~~

## 12. Detection verification

Run each linked SPL unchanged. DET-03 checks the executable and an encoded flag followed by at least four Base64-like characters; it does not decode or verify execution. Expect a high row with detection_id/name, _time, dest_host, user, Image, CommandLine, ParentImage, ProcessGuid, ParentProcessGuid, event_count=1, first_seen/last_seen and MITRE ID/name.

DET-04 checks cmd Image and PowerShell ParentImage, then looks up the observed parent by host and lowercased GUID in the selected time range; no fixed correlation interval is encoded. Expect a medium child row with the same process context, ParentCommandLine, relationship_evidence=guid_verified, event_count=2, first_seen at parent _time and last_seen at child _time. Equal timestamps are allowed here.

## 13. Scheduled alert verification

Use the [scheduler procedure](README.md#scheduled-alert-verification) for both alerts. DET-03 (high): proposed every minute, earliest=-2m/latest=-1m, event in newest completed minute. DET-04 (medium): every minute, earliest=-15m/latest=-1m, child in newest completed minute with parent included. Proposed throttle is 1h by host and ProcessGuid (child GUID for DET-04); verify the deployed key uses actual result fields such as dest_host.

## 14. Positive test

Run the two positive commands in section 9. Verify one scoped match per detection, compare the lineage against both raw events, and capture the two scheduled occurrences.

## 15. Negative test

**WS01 / PowerShell.** Launch a plain PowerShell command. Expect a process event but no DET-03 match.

~~~powershell
powershell.exe -NoProfile -Command "Write-Output 'SOCLAB_S03_PLAIN'"
~~~

From the WS01 console, open **Win+R**, not PowerShell. **WS01 / Windows Run (CMD command):** this starts cmd directly and prints a marker; confirm ParentImage is not PowerShell and no DET-04 match occurs.

~~~cmd
cmd.exe /d /c echo SOCLAB_S03_DIRECT
~~~

## 16. Boundary test

**WS01 / PowerShell.** Supply one Base64-like character. The process should reject the argument and exit; if Sysmon retained the short argument, the regex should return no DET-03 row.

~~~powershell
powershell.exe -NoProfile -EncodedCommand A
~~~

For DET-04, rerun the positive search with earliest after the parent but at or before the child. Confirm the child remains visible but the parent does not. Expect no DET-04 row even though ParentImage and ParentProcessGuid are populated. Restore the picker, not the saved alert.

## 17. Evidence collection checklist

Save real evidence under **test-results/evidence/S03/**: **test-log.md**, **raw-event.json**, **detection-result.csv**, **triggered-alert.png**, **positive-test.csv**, **negative-test.csv**, and **boundary-test.csv**. Follow the [evidence checklist](README.md#evidence-collection-and-validation-checklist) for timestamps/time zone, observed source and target, test identity, search bounds, SPL revision, result counts, SID and evidence handling. Preserve both lineage events, both GUIDs, the clipped search window and the separate scheduled SIDs.

## 18. PASS/FAIL/BLOCKED criteria

Score each rule separately. PASS requires the expected manual cases, positive scheduled trigger and cleanup. FAIL means a case with confirmed source events/fields or an eligible alert disagrees with expectations. BLOCKED means required Sysmon coverage, fields, launch permission or scheduler evidence is unavailable. Unrun is UNTESTED.

## 19. Troubleshooting

- Missing Event 1: check Sysmon process-create coverage and Operational source forwarding.
- Raw without a match: inspect Image and arguments for DET-03; for DET-04 include the parent, check matching host and GUID and compare timestamps. A long-lived shell's event might be out of range.
- Manual match without alert: compare the event or child time, saved bounds, ingestion lag and throttles via the [scheduler procedure](README.md#scheduled-alert-verification).

## 20. Cleanup and rollback

Marker processes exit automatically. Close any test-only console and verify no test process remains. No files or scheduled tasks were created by the commands. Leave Sysmon and auditing unchanged.

## 21. Related incident report

[IR-02](../incident-reports/IR-02.md) — future process and task evidence analysis.
