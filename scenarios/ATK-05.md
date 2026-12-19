# S05 — Local Account Creation and Privileged Group Modification

## 2. Objective

Verify classification of a local account creation and SID-based detection of a member added to the local Administrators group. The two SPLs are independent; the operator links them by SID.

## 3. Target detection rules

[DET-06 SPL](../detections/windows/DET-06.spl) ([metadata](../rules/DET-06.md)) and [DET-07 SPL](../detections/windows/DET-07.spl) ([metadata](../rules/DET-07.md)).

## 4. MITRE ATT&CK mapping

T1136.001 — Local Account; T1098.007 — Additional Local or Domain Groups. A disabled lab identity is never used to log in or exercise privileges.

## 5. Source and target assets

Use a legitimate administrative console on WS01 (10.10.20.3). This is a local Windows SAM operation, not a Kali remote action or DC01 (10.10.20.2) domain change. Splunk is 192.168.1.101.

## 6. Prerequisites

Confirm WS01 is a workstation, not a domain controller, the LocalAccounts cmdlets are available in 64-bit PowerShell, and success auditing is enabled for User Account Management and Security Group Management. Confirm local Administrators resolves by SID and an existing approved nonprivileged local test group is available for the negative case.

## 7. Required tools

WS01 elevated 64-bit Windows PowerShell, Event Viewer and Splunk Search with scheduler/trigger access.

## 8. Pre-flight checks

**WS01 / elevated PowerShell.** Reads workstation role, computer name, effective audit policies and built-in Administrators group identity. Expect DomainRole 0 or 1 for a workstation, both success audit subcategories and group SID S-1-5-32-544 regardless of display language. Do not run administrative steps on DC01.

~~~powershell
Get-CimInstance Win32_ComputerSystem | Select-Object Name, DomainRole
auditpol.exe /get /category:*
Get-LocalGroup -SID 'S-1-5-32-544' | Select-Object Name,SID
~~~

## 9. Attack simulation procedure

**WS01 / elevated PowerShell.** Choose a unique 1–12 character run ID. The account is created disabled with a test password entered in a secure prompt. Expect a disabled account and a new SID. Record both the exact name and SID for rollback. Never sign in as this identity.

~~~powershell
$runId = Read-Host 'Unique run ID (1 to 12 letters, digits, or underscores)'
if ($runId -notmatch '^[a-zA-Z0-9_]{1,12}$') { throw 'Invalid run ID.' }
$userName = 'SOCLAB_{0}' -f $runId
if (Get-LocalUser | Where-Object Name -eq $userName) { throw 'Account already exists.' }
$password = Read-Host 'New test account password (not recorded)' -AsSecureString
try {
    $account = New-LocalUser -Name $userName -Password $password -Disabled -Description 'SOC homelab validation only' -ErrorAction Stop
} finally {
    $password.Dispose()
    Remove-Variable password
}
$account | Select-Object Name, Enabled, SID
~~~

**WS01 / same elevated PowerShell session.** After confirming the saved SID and the disabled state, add that exact local principal to the built-in group. Expect that SID in the returned membership and a 4732. Keep the account disabled. Copy the evidence and remove privileged membership promptly; the scheduled search uses historical event data.

~~~powershell
$adminSid = 'S-1-5-32-544'
$account = Get-LocalUser -SID $account.SID -ErrorAction Stop
if ($account.Enabled -or $account.Name -ne $userName) { throw 'Not the disabled run account.' }
Add-LocalGroupMember -SID $adminSid -Member $account -ErrorAction Stop
Get-LocalGroupMember -SID $adminSid -ErrorAction Stop | Where-Object SID -eq $account.SID
~~~

## 10. Expected endpoint telemetry

4720: SubjectUserName/SubjectDomainName identify the actor; TargetUserName, TargetDomainName and TargetSid describe the created account. The member workstation name generally appears as the target domain for a local account. 4732: TargetSid identifies the group; MemberSid identifies the subject of the addition and should equal the 4720 TargetSid. MemberName can be a distinguished name or not resolved; it is not the actor. Preserve both event record IDs.

## 11. Splunk raw event verification queries

**Splunk / SPL.** Set an absolute range including the account creation and membership changes. Verify the source, event type and actual WS01 identity.

~~~spl
index=windows (source="XmlWinEventLog:Security" OR source="WinEventLog:Security") (EventCode=4720 OR EventCode=4732)
| sort 0 +_time
| table _time _indextime index sourcetype source host EventCode _raw
~~~

**Splunk / SPL.** Replace the observed SID. Compare role-specific TargetSid and MemberSid, actor and effective host short name. If no row appears, remove the final SID filter temporarily to see whether fields are missing.

~~~spl
index=windows (source="XmlWinEventLog:Security" OR source="WinEventLog:Security") (EventCode=4720 OR EventCode=4732)
| eval event_host=coalesce(Computer,host), host_short=lower(mvindex(split(event_host,"."),0))
| where TargetSid="<OBSERVED_TEST_ACCOUNT_SID>" OR MemberSid="<OBSERVED_TEST_ACCOUNT_SID>"
| table _time EventCode host Computer event_host host_short SubjectUserName SubjectDomainName TargetUserName TargetDomainName TargetSid MemberName MemberSid
~~~

## 12. Detection verification

Run both linked searches unchanged. DET-06 (medium) selects 4720 with a usable TargetUserName and a case-insensitive equality between TargetDomainName and the first label of Computer or host. It does not verify the account SID itself. Expect detection_id/name, severity, _time, dest_host, user, actor, actor_domain, created_sid, account_scope=local_by_domain_host_match, event_count=1, first_seen/last_seen and MITRE ID/name.

DET-07 (high) selects 4732 with TargetSid=S-1-5-32-544, regardless of name or whether member fields are present. Expect the common metadata plus user (MemberName), actor/domain, group_sid, group_name, added_member_sid and added_member_name. Each rule is single-event with no threshold, join or order requirement.

## 13. Scheduled alert verification

Use the [scheduler and trigger procedure](README.md#scheduled-alert-verification) for each rule. Proposed: every minute, earliest=-2m/latest=-1m, newest completed event minute; suppress 1h by host/created_sid (or host/user if SID absent) for DET-06, and by host/group_sid/added_member_sid for DET-07. Compare the actual alert's severity and settings with the medium and high result severities and confirm triggers separately.

## 14. Positive test

Create the disabled account, then add it to Administrators using section 9. Expect one scoped DET-06 row and one DET-07 row, each with its own scheduled evidence. Check actor versus target, equality of account/member SID and the built-in group SID. Do not use the account.

## 15. Negative test

After the positive case's evidence is captured, remove administrative membership using section 20 before testing the nonprivileged group. Keep the disabled account for this case. **WS01 / same elevated PowerShell session.** Enter the exact name of an existing approved nonprivileged local test group that has no administrative roles or equivalent rights. Expect one 4732 with that group's SID (not 544), no DET-07 row, and no new 4720 or DET-06 row since no account was created. Use an absolute range that excludes the creation event.

~~~powershell
$group = Get-LocalGroup -Name (Read-Host 'Approved nonprivileged local test group') -ErrorAction Stop
if ($group.SID.Value -eq 'S-1-5-32-544') { throw 'Not a nonprivileged test group.' }
if (Get-LocalGroupMember -SID $group.SID -ErrorAction Stop | Where-Object SID -eq $account.SID) { throw 'Already a member; choose another approved group.' }
Add-LocalGroupMember -SID $group.SID -Member $account -ErrorAction Stop
Get-LocalGroupMember -SID $group.SID -ErrorAction Stop | Where-Object SID -eq $account.SID
~~~

## 16. Boundary test

For DET-06, test the host/domain heuristic with actual data: inspect the positive 4720's full Computer name and target domain. If Computer is FQDN and TargetDomainName its short label, expect it to match. If existing authorized historical DC01 4720 evidence has a domain not equal to the recording host's short name, search that event as a non-match without creating a domain account. Record which edge was available; if neither sample exists, mark this heuristic edge BLOCKED rather than fabricating it.

For DET-07, clip the positive search range to after the 4720 but include the 4732 (leave time between the operations to make this possible). Expect DET-07 to still match and DET-06 to have no result for this account. If the group display name is localized, verify it still matches solely on SID.

## 17. Evidence collection checklist

Save real evidence under **test-results/evidence/S05/**: **test-log.md**, **raw-event.json**, **detection-result.csv**, **triggered-alert.png**, **positive-test.csv**, **negative-test.csv**, and **boundary-test.csv**. Follow the [evidence checklist](README.md#evidence-collection-and-validation-checklist) for timestamps/time zone, observed source and target, test identity, search bounds, SPL revision, result counts, SID and evidence handling. Preserve actor/target, created and member SID, the group SID for each case and confirmed membership/account removal. Never capture the password.

## 18. PASS/FAIL/BLOCKED criteria

Score each rule separately. PASS requires expected raw/manual case evidence, a positive scheduled trigger and rollback. FAIL applies when a fully observed case or eligible trigger contradicts an expectation or rollback leaves test state behind. BLOCKED applies when required audit events, parser fields, a permitted operation/boundary sample or trigger evidence is unavailable. Unrun is UNTESTED.

## 19. Troubleshooting

- Missing events: verify workstation role, local operation success, relevant audit subcategory and Security forwarding.
- Raw but no match: compare TargetDomainName with host_short for DET-06; verify TargetSid is the group SID and MemberSid the account SID for DET-07. Missing member data can still yield a DET-07 row.
- Manual match but no trigger: review each alert's search interval, late indexing, conditions and throttle via the [scheduler checklist](README.md#scheduled-alert-verification).

## 20. Cleanup and rollback

**WS01 / elevated PowerShell.** Use the recorded test SID to remove only this run's membership. Run the first block after the positive case and again after the negative case if applicable. If reopening the console, set the optional group using the recorded SID as prompted; leave blank unless this run added the negative membership. Confirm the test SID is absent from both groups before deleting the account.

~~~powershell
$cleanupSid = Read-Host 'Recorded SID of the disabled test account'
$account = Get-LocalUser -SID $cleanupSid -ErrorAction Stop
if ($account.Name -notmatch '^SOCLAB_[a-zA-Z0-9_]{1,12}$' -or $account.Enabled) { throw 'Not the expected disabled account.' }
$negativeGroupSid = Read-Host 'Recorded negative group SID, only if this run added that membership (otherwise blank)'
$groupSids = @('S-1-5-32-544')
if ($negativeGroupSid) { $groupSids += $negativeGroupSid }
foreach ($groupSid in $groupSids) {
    if (Get-LocalGroupMember -SID $groupSid -ErrorAction Stop | Where-Object SID -eq $account.SID) {
        Remove-LocalGroupMember -SID $groupSid -Member $account -ErrorAction Stop
    }
    Get-LocalGroupMember -SID $groupSid -ErrorAction Stop | Where-Object SID -eq $account.SID
}
~~~

**WS01 / same elevated PowerShell session.** After verifying both membership checks, remove the exact run account and confirm there is no remaining local user with that SID. Do not clear event logs.

~~~powershell
Remove-LocalUser -SID $account.SID -Confirm -ErrorAction Stop
Get-LocalUser | Where-Object SID -eq $account.SID
~~~

## 21. Related incident report

[IR-03](../incident-reports/IR-03.md) — future investigation of local account and privileged group changes.
