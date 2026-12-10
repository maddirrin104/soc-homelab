# DET-03 — PowerShell Encoded Command Execution

- **Status:** UNTESTED
- **Version:** 1.1
- **Last tested:** Never; no live Splunk evidence is stored.
- **SPL:** [detections/windows/DET-03.spl](../detections/windows/DET-03.spl)
- **Severity:** high
- **ATT&CK:** T1059.001 PowerShell. Mapping describes possible behavior, not proven intent.

## Objective and telemetry

PowerShell/pwsh executable plus -EncodedCommand, -enc, -ec or -e followed by Base64-like argument; require argument boundary.

Required telemetry: Sysmon Event ID 1 with process command line.

Required or candidate extracted fields: Image, CommandLine, User, ParentImage, ProcessGuid, ParentProcessGuid, host, _time. Candidate mappings require live verification.

## Validation plan

- **Positive:** S03: benign encoded PowerShell command that produces Sysmon 1.
- **Negative:** Ordinary PowerShell command; -ExecutionPolicy; flag in a different process name.
- **Boundary and edge:** Mixed case, quoted flag, slash prefix, malformed payload, abbreviation and missing CommandLine.
- **Expected output:** Process event with image, command line, parent image, GUIDs, user and event_count=1.
- **Observed output:** None recorded. Evidence: none.

## Operations

- **Schedule and suppression proposal:** Every minute; look back 2 minutes with 1-minute ingestion lag; suppress by host + ProcessGuid for 1 hour.
- **Known limitations:** Encoded text is not proof of malicious content; only common aliases are covered; command-line truncation and renaming can evade.
- **Triage:** Review parent and child tree, decode Base64 as UTF-16LE in a safe investigation environment, and establish script purpose.
- **Response:** Preserve the related raw events and timeline; escalate only after confirming the activity is unauthorized.
