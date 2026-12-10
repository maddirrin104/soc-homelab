# DET-02 — Successful Windows Logon After Failures

- **Status:** UNTESTED
- **Version:** 1.1
- **Last tested:** Never; no live Splunk evidence is stored.
- **SPL:** [detections/windows/DET-02.spl](../detections/windows/DET-02.spl)
- **Severity:** high
- **ATT&CK:** T1110.001 Password Guessing; T1078 Valid Accounts only after context review. Mapping describes possible behavior, not proven intent.

## Objective and telemetry

At least three earlier 4625 in 10 minutes, then first 4624 for same user/source/host/logon type (3 or 10). Equal-time failures are sorted after success.

Required telemetry: Windows Security 4624 and 4625 on same authenticating host.

Required or candidate extracted fields: TargetUserName, TargetDomainName, IpAddress, LogonType, Computer/host, _time; fallbacks as in DET-01. Candidate mappings require live verification.

## Validation plan

- **Positive:** S02: three failures followed by one success for the same tuple.
- **Negative:** Isolated success; failures after success; a different source, host, account or logon type.
- **Boundary and edge:** 10-minute boundary; equal timestamps; late arrivals; another success in same window; missing domain/IP.
- **Expected output:** Success _time; failures_before_success, event_count, first_seen failure, last_seen success and correlation keys.
- **Observed output:** None recorded. Evidence: none.

## Operations

- **Schedule and suppression proposal:** Every minute; look back 12 minutes with 1-minute ingestion lag; alert only on success in the newest completed minute; suppress by user + src_ip + dest_host + logon_type for 10 minutes.
- **Known limitations:** Event time ties and clock skew limit ordering certainty. Separate domainless identities can collide. Repeated successes within 10 minutes are suppressed by query.
- **Triage:** Inspect 4624 Logon ID, logon type and 4625 status codes; check whether source, account and target really match and whether success was authorized.
- **Response:** Preserve the related raw events and timeline; escalate only after confirming the activity is unauthorized.
