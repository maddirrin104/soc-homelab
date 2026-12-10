# DET-04 — PowerShell Spawning Command Shell

- **Status:** UNTESTED
- **Version:** 1.1
- **Last tested:** Never; no live Splunk evidence is stored.
- **SPL:** [detections/windows/DET-04.spl](../detections/windows/DET-04.spl)
- **Severity:** medium
- **ATT&CK:** T1059.001 PowerShell and T1059.003 Windows Command Shell; output records child technique. Mapping describes possible behavior, not proven intent.

## Objective and telemetry

Match cmd.exe ParentProcessGuid to an observed PowerShell ProcessGuid on same host and require parent event time <= child.

Required telemetry: Sysmon Event ID 1 for both PowerShell parent and cmd child.

Required or candidate extracted fields: Image, ParentImage, ProcessGuid, ParentProcessGuid, User, host, _time. Candidate mappings require live verification.

## Validation plan

- **Positive:** S03: PowerShell process starts cmd.exe and both Sysmon events are present.
- **Negative:** cmd.exe launched directly or by another parent.
- **Boundary and edge:** Parent just outside lookback; GUID missing; equal timestamps; two matching GUIDs on different hosts.
- **Expected output:** Child event, parent/child GUIDs, relationship_evidence=guid_verified, first_seen parent, last_seen child.
- **Observed output:** None recorded. Evidence: none.

## Operations

- **Schedule and suppression proposal:** Every minute; look back 15 minutes; alert only child events in newest completed minute; suppress by host + ProcessGuid for 1 hour.
- **Known limitations:** Missing parent event yields no alert; lookback and clock skew affect verification. ParentImage alone is insufficient.
- **Triage:** Open the two raw Sysmon events, verify GUID and times, inspect both command lines and lineage.
- **Response:** Preserve the related raw events and timeline; escalate only after confirming the activity is unauthorized.
