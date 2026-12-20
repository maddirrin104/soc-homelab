# DET-02 — Successful Windows Logon After Failures

- **Status:** PASS for the WS01 replay and synthetic regression; DC01 source replay BLOCKED.
- **Version:** 1.2
- **Last tested:** 2026-12-20 UTC — [regression evidence](../test-results/evidence/detection-regression.md#post-fix-verification).
- **SPL:** [detections/windows/DET-02.spl](../detections/windows/DET-02.spl)
- **Severity:** high
- **ATT&CK:** T1110.001 Password Guessing; T1078 Valid Accounts only after context review. Mapping describes possible behavior, not proven intent.

## Objective and telemetry

Match the first 4624 after at least three 4625 events less than ten minutes earlier, grouped by account, source, host and logon type (3 or 10). Trim and lowercase the domain and map `MINILAB` to `mini.lab` before constructing the account key. Sort equal-time failures after successes so they do not count toward the threshold. Only the first success in that tuple's current window is eligible.

Required telemetry: Windows Security 4624 and 4625 on same authenticating host.

Required or candidate extracted fields: TargetUserName, TargetDomainName, IpAddress, LogonType, Computer/host, _time; fallbacks as in DET-01. Candidate mappings require live verification.

## Validation plan

- **Positive:** S02: three failures followed by one success for the same tuple.
- **Negative:** Isolated success; failures after success; a different source, host, account or logon type.
- **Boundary and edge:** 10-minute boundary; equal timestamps; late arrivals; another success in same window; missing domain/IP.
- **Expected output:** Success _time; failures_before_success, event_count, first_seen failure, last_seen success and correlation keys.
- **Observed output:** One match in each historical WS01 window, with four and fifteen preceding failures; corrected results field-for-field equal to the matching deployed results. Twenty synthetic cases passed, including alias normalization, tuple isolation, strict ordering, repeated successes and the 599/600/601-second cutoff. No DC01 source events were accessible to the analyst role. See [live and synthetic results](../test-results/evidence/detection-regression.md#post-fix-verification).

## Operations

- **Schedule and suppression proposal:** Every minute; look back 12 minutes with 1-minute ingestion lag; alert only on success in the newest completed minute; suppress by user + src_ip + dest_host + logon_type for 10 minutes.
- **Known limitations:** Event time ties and clock skew limit ordering certainty. Separate domainless identities can collide. The query suppresses repeated successes within a rolling window in one search; it does not deduplicate redispatches of an overlapping scheduled search.
- **Triage:** Inspect 4624 Logon ID, logon type and 4625 status codes; check whether source, account and target really match and whether success was authorized.
- **Response:** Preserve the related raw events and timeline; escalate only after confirming the activity is unauthorized.
