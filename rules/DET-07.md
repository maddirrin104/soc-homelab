# DET-07 — User Added to Local Administrators

- **Status:** UNTESTED
- **Version:** 1.1
- **Last tested:** Never; no live Splunk evidence is stored.
- **SPL:** [detections/windows/DET-07.spl](../detections/windows/DET-07.spl)
- **Severity:** high
- **ATT&CK:** T1098.007 Additional Local or Domain Groups. Mapping describes possible behavior, not proven intent.

## Objective and telemetry

Select group SID S-1-5-32-544, not localized group name; actor is SubjectUserName and target member is MemberName/MemberSid.

Required telemetry: Windows Security 4732 on target host.

Required or candidate extracted fields: TargetSid, TargetUserName, MemberSid, MemberName, SubjectUserName, SubjectDomainName, Computer/host, _time. Candidate mappings require live verification.

## Validation plan

- **Positive:** S05: add test user to local Administrators and verify 4732.
- **Negative:** Add user to a nonprivileged local group.
- **Boundary and edge:** Localized group name; MemberName as DN; absent MemberSid; event from unexpected host.
- **Expected output:** Member as user, actor, group SID/name, member SID/name, host and event_count=1.
- **Observed output:** None recorded. Evidence: none.

## Operations

- **Schedule and suppression proposal:** Every minute; look back 2 minutes with 1-minute ingestion lag; suppress by host + group_sid + added_member_sid for 1 hour.
- **Known limitations:** 4732 shows a membership addition, not malicious intent; no evidence of logon or privilege use by itself.
- **Triage:** Confirm target host, group SID, actor authorization, member SID resolution and adjacent 4720/4733 events.
- **Response:** Preserve the related raw events and timeline; escalate only after confirming the activity is unauthorized.
