# DET-09 — Successful SSH Login After Failures

- **Status:** Synthetic regression PASS; live SSH replay BLOCKED.
- **Version:** 1.2
- **Last tested:** 2026-12-20 UTC — [regression evidence](../test-results/evidence/detection-regression.md#post-fix-verification).
- **SPL:** [detections/linux/DET-09.spl](../detections/linux/DET-09.spl)
- **Severity:** high for password success; medium for publickey success
- **ATT&CK:** T1110.001 Password Guessing; T1078 only with further evidence. Mapping describes possible behavior, not proven intent.

## Objective and telemetry

Correlate at least three failed passwords less than ten minutes before the first accepted login for an exact-case username, source IP and host. Count the current event in `streamstats`: on a success row, exactly one success in the window means there was no earlier processed success. Equal-time failures sort after the success and do not count; password and public-key successes share the suppression key. Report the accepted method explicitly.

Required telemetry: Ubuntu sshd Failed password and Accepted password/publickey messages.

Required or candidate extracted fields: _raw auth result/method, username, source IP/port; host, _time. Candidate mappings require live verification.

## Validation plan

- **Positive:** S06: three failures then Accepted password; separately test Accepted publickey.
- **Negative:** Accepted without failures; failures after success; differing username case/source.
- **Boundary and edge:** 10-minute boundary; equal timestamps; accepted public key after password failures; NAT and clock skew.
- **Expected output:** Success time, auth_method, correlation_type, failures_before_success, first_seen, last_seen and tuple.
- **Observed output:** Twenty synthetic cases passed, including raw-message extraction, both acceptance methods, split tuples, repeat suppression and the 599/600/601-second cutoff. Both historical windows completed without the original SPL error, but returned zero with Linux excluded by the analyst role; the live regression remains BLOCKED. See [live and synthetic results](../test-results/evidence/detection-regression.md#post-fix-verification).

## Operations

- **Schedule and suppression proposal:** Every minute; look back 12 minutes with 1-minute ingestion lag; alert only newest completed minute; suppress by host + src_ip + exact-case user + auth_method for 10 minutes.
- **Known limitations:** Public-key success does not mean password was guessed. Same username and source may represent separate actors behind NAT. The query suppresses later successes within a rolling window in one search; separate scheduler throttling is needed for overlapping redispatches.
- **Triage:** Inspect successful auth method, authorized key or password use, session ID, source and subsequent sudo activity.
- **Response:** Preserve the related raw events and timeline; escalate only after confirming the activity is unauthorized.
