# DET-05 — Suspicious Scheduled Task Creation

- **Status:** UNTESTED
- **Version:** 1.1
- **Last tested:** Never; no live Splunk evidence is stored.
- **SPL:** [detections/windows/DET-05.spl](../detections/windows/DET-05.spl)
- **Severity:** medium or high by action
- **ATT&CK:** T1053.005 Scheduled Task. Mapping describes possible behavior, not proven intent.

## Objective and telemetry

Emit only tasks whose action contains encoded PowerShell or selected script interpreters. Plain PowerShell and other ordinary 4698 events remain available for baseline review.

Required telemetry: Windows Security 4698 with TaskContent XML and TaskName.

Required or candidate extracted fields: TaskName or Task_Name, TaskContent, SubjectUserName, SubjectDomainName, Computer/host, _time. Candidate mappings require live verification.

## Validation plan

- **Positive:** S04: create a test task with a benign encoded PowerShell action, then remove it.
- **Negative:** Create a routine task with a plain PowerShell or other nonmatching action; no 4698.
- **Boundary and edge:** TaskContent absent; XML escaping; renamed executable; task created by approved administrator.
- **Expected output:** Task, actor, classification, action XML, host and event_count=1.
- **Observed output:** None recorded. Evidence: none.

## Operations

- **Schedule and suppression proposal:** Every minute; look back 2 minutes with 1-minute ingestion lag; suppress by host + task_name + actor for 1 hour.
- **Known limitations:** Simple content matches can miss indirect execution and can flag legitimate automation. No allowlist is assumed.
- **Triage:** Inspect task XML, command and arguments, author, run-as principal, trigger, actor and approved change record.
- **Response:** Preserve the related raw events and timeline; escalate only after confirming the activity is unauthorized.
