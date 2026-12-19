# S04 — Suspicious Scheduled Task Creation

## 2. Objective

Validate classification of Windows Security 4698 task content using an inert task registration, not task execution.

## 3. Target detection rules

[DET-05 SPL](../detections/windows/DET-05.spl) and [rule metadata](../rules/DET-05.md).

## 4. MITRE ATT&CK mapping

T1053.005 — Scheduled Task. Approved registration does not show execution or persistence.

## 5. Source and target assets

WS01 (10.10.20.3), using its legitimate administrative console; no Kali remote execution is assumed. Splunk is 192.168.1.101.

## 6. Prerequisites

Authorization to register and remove transient tasks on WS01; Windows Task Scheduler; success auditing for Other Object Access Events; Windows Security forwarding with TaskName and TaskContent XML.

## 7. Required tools

Elevated Windows PowerShell and ScheduledTasks cmdlets, Task Scheduler or Event Viewer, and Splunk Search and alert history.

## 8. Pre-flight checks

**WS01 / elevated PowerShell.** Read effective Security audit categories. Look for success auditing for Other Object Access Events, using the localized name if applicable. Confirm the recording host and existing forwarded 4698 format if a sample is available.

~~~powershell
auditpol.exe /get /category:*
~~~

## 9. Attack simulation procedure

**WS01 / elevated PowerShell.** Run once per case using the same unique run ID. This registers a disabled task with no triggers under the current interactive user at limited run level and disallows demand starts; do not launch it. Expect an unused root task name, a successful registration with State=Disabled, TriggerCount=0 and AllowDemandStart=False, and one 4698. If registration succeeds but inspection fails, still perform exact-name rollback.

~~~powershell
$runId = Read-Host 'Unique run ID (1 to 24 letters, digits, hyphens or underscores)'
if ($runId -notmatch '^[a-zA-Z0-9_-]{1,24}$') { throw 'Invalid run ID.' }
$testCase = Read-Host 'Case: POS, NEG or EDGE'
$taskName = 'SOCLAB_S04_{0}_{1}' -f $runId, $testCase
$description = 'SOC lab detection validation; no triggers.'
switch -Exact ($testCase) {
    'POS' {
        $marker = "Write-Output 'SOCLAB_S04_TASK'"
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($marker))
        $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -EncodedCommand $encoded"
    }
    'NEG' {
        $action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/d /c echo SOCLAB_S04_TASK'
    }
    'EDGE' {
        $description = 'SOC lab XML boundary marker: wscript.exe (description only).'
        $action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/d /c echo SOCLAB_S04_TASK'
    }
    default { throw 'Unknown test case.' }
}
$existing = Get-ScheduledTask -TaskPath '\' -ErrorAction Stop
if ($existing.TaskName -contains $taskName) { throw 'Task name already exists.' }
$principal = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -Disable -DisallowDemandStart
$definition = New-ScheduledTask -Action $action -Principal $principal -Settings $settings -Description $description
Register-ScheduledTask -TaskName $taskName -TaskPath '\' -InputObject $definition -ErrorAction Stop | Out-Null
Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction Stop |
    Select-Object TaskName, State, @{Name='TriggerCount'; Expression={ @($_.Triggers | Where-Object { $_ }).Count }}, @{Name='AllowDemandStart'; Expression={ $_.Settings.AllowDemandStart }}
~~~

## 10. Expected endpoint telemetry

A Security 4698 per registration with task name, XML, subject actor/domain and computer. POS XML should contain powershell.exe and the encoded argument. NEG has plain cmd echo. EDGE has plain cmd echo and an interpreter name only in the description. Verify actual XML, not just the event title.

## 11. Splunk raw event verification queries

**Splunk / SPL.** Set a narrow absolute range around the registrations. Locate task event IDs and verify raw XML/source.

~~~spl
index=windows (source="XmlWinEventLog:Security" OR source="WinEventLog:Security") EventCode=4698
| sort 0 +_time
| table _time _indextime index sourcetype source host EventCode _raw
~~~

**Splunk / SPL.** Verify extracted task name, content, actor and host. Replace the placeholder with the run ID; compare exact task names in the results.

~~~spl
index=windows (source="XmlWinEventLog:Security" OR source="WinEventLog:Security") EventCode=4698
| eval task_name=coalesce(TaskName,Task_Name), task_content=coalesce(TaskContent,"")
| where like(task_name,"%SOCLAB_S04_<RUN_ID>%")
| table _time host Computer task_name task_content SubjectUserName SubjectDomainName
~~~

## 12. Detection verification

Run [DET-05](../detections/windows/DET-05.spl) unchanged. It requires a non-null task name and classifies the whole TaskContent string. An encoded flag within the regex span after powershell.exe or pwsh.exe yields high; otherwise an occurrence of mshta.exe, wscript.exe, cscript.exe, regsvr32.exe or rundll32.exe yields medium. No task-name allowlist, XML element parsing, grouping threshold or cross-event ordering is in the rule.

Inspect detection_id/name, severity, _time, dest_host, user, actor, actor_domain, task_name, classification, task_content, event_count=1, first_seen/last_seen and MITRE ID/name. POS should be encoded_powershell_action. EDGE is a known overmatch, not proof the description was executed.

## 13. Scheduled alert verification

Use the [scheduler and trigger procedure](README.md#scheduled-alert-verification). Proposed: every minute, earliest=-2m/latest=-1m, newest completed event minute, suppress 1h by host/task_name/actor. Verify the high result and deployed alert severity separately. EDGE can legitimately generate a medium SPL result and may trigger under current settings.

## 14. Positive test

Register POS. Confirm the task is disabled with zero triggers and demand start disallowed, inspect the 4698 and classification, and verify the scheduled trigger. Do not run the task.

## 15. Negative test

Register NEG. Expect a real 4698 but no DET-05 result because the XML lacks matching indicators.

## 16. Boundary test

Register EDGE. Check the interpreter name only appears in the XML description. Expect a medium script_interpreter_action row if that text is retained, because the regex scans the entire XML. If XML is missing in Splunk, document the telemetry gap rather than claiming a non-match.

## 17. Evidence collection checklist

Save real evidence under **test-results/evidence/S04/**: **test-log.md**, **raw-event.json**, **detection-result.csv**, **triggered-alert.png**, **positive-test.csv**, **negative-test.csv**, and **boundary-test.csv**. Follow the [evidence checklist](README.md#evidence-collection-and-validation-checklist) for timestamps/time zone, observed source and target, test identity, search bounds, SPL revision, result counts, SID and evidence handling. Keep actor, action/description excerpts, final classification, exact task names, task settings and verification of their removal.

## 18. PASS/FAIL/BLOCKED criteria

PASS: positive/manual and schedule verified, negative non-match and boundary overmatch documented, tasks removed. FAIL: a fully observed case or eligible alert does not meet the specified expectation. BLOCKED: registration, audit/XML collection or trigger evidence unavailable. Unrun is UNTESTED.

## 19. Troubleshooting

- Missing 4698: confirm successful registration, effective success auditing and forwarding.
- Raw but no positive row: check TaskName/Task_Name, full TaskContent extraction, command-to-argument text, quoting and Base64-like characters.
- Manual match but no trigger: compare actual scheduled bounds, ingestion lag, alert condition and throttle via the [scheduler checklist](README.md#scheduled-alert-verification).

## 20. Cleanup and rollback

**WS01 / elevated PowerShell.** For each task this run successfully registered, preview the exact root task and confirm its removal. The final query should show no task with that exact name. Execute rollback even if alert validation was unsuccessful. Do not delete pre-existing tasks.

~~~powershell
$taskName = Read-Host 'Exact SOCLAB_S04_ task name created by this run'
if ($taskName -notmatch '^SOCLAB_S04_[a-zA-Z0-9_-]{1,24}_(POS|NEG|EDGE)$') { throw 'Not a scenario task name.' }
Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction Stop
Unregister-ScheduledTask -TaskName $taskName -TaskPath '\' -Confirm -ErrorAction Stop
Get-ScheduledTask -TaskPath '\' -ErrorAction Stop | Where-Object TaskName -eq $taskName
~~~

## 21. Related incident report

[IR-02](../incident-reports/IR-02.md) — future analysis of process and task evidence.
