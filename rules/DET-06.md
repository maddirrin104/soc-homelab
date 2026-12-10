# DET-06 — New Local User Account Created

- **Status:** UNTESTED
- **Version:** 1.1
- **Last tested:** Never; no live Splunk evidence is stored.
- **SPL:** [detections/windows/DET-06.spl](../detections/windows/DET-06.spl)
- **Severity:** medium
- **ATT&CK:** T1136.001 Local Account. Mapping describes possible behavior, not proven intent.

## Objective and telemetry

Require TargetDomainName to equal the event host short name; keep actor separate from created account.

Required telemetry: Windows Security 4720 on a member workstation or server.

Required or candidate extracted fields: TargetUserName, TargetDomainName, TargetSid, SubjectUserName, SubjectDomainName, Computer/host, _time. Candidate mappings require live verification.

## Validation plan

- **Positive:** S05: create a local test account on WS01; confirm 4720 there.
- **Negative:** Domain account creation on DC01; existing account logon.
- **Boundary and edge:** FQDN vs short host; renamed computer; absent domain; DC local-account assumptions.
- **Expected output:** Created user, actor, SID, host, account_scope=local_by_domain_host_match and event_count=1.
- **Observed output:** None recorded. Evidence: none.

## Operations

- **Schedule and suppression proposal:** Every minute; look back 2 minutes with 1-minute ingestion lag; suppress by host + created_sid, or host + user if SID absent, for 1 hour.
- **Known limitations:** Host/domain equality is a heuristic, not SID proof. Validate WS01 as a member host and DC01 as a domain controller before relying on it.
- **Triage:** Check TargetSid, target domain, host role, actor, change request and subsequent group additions/logons.
- **Response:** Preserve the related raw events and timeline; escalate only after confirming the activity is unauthorized.
