# DET-09 — Successful SSH Login After Failures

- **Status:** UNTESTED
- **Version:** 1.1
- **Last tested:** Never; no live Splunk evidence is stored.
- **SPL:** [detections/linux/DET-09.spl](../detections/linux/DET-09.spl)
- **Severity:** high for password success; medium for publickey success
- **ATT&CK:** T1110.001 Password Guessing; T1078 only with further evidence. Mapping describes possible behavior, not proven intent.

## Objective and telemetry

Correlate three prior failed passwords with first accepted login in 10 minutes for exact-case username/source/host; report accepted method explicitly.

Required telemetry: Ubuntu sshd Failed password and Accepted password/publickey messages.

Required or candidate extracted fields: _raw auth result/method, username, source IP/port; host, _time. Candidate mappings require live verification.

## Validation plan

- **Positive:** S06: three failures then Accepted password; separately test Accepted publickey.
- **Negative:** Accepted without failures; failures after success; differing username case/source.
- **Boundary and edge:** 10-minute boundary; equal timestamps; accepted public key after password failures; NAT and clock skew.
- **Expected output:** Success time, auth_method, correlation_type, failures_before_success, first_seen, last_seen and tuple.
- **Observed output:** None recorded. Evidence: none.

## Operations

- **Schedule and suppression proposal:** Every minute; look back 12 minutes with 1-minute ingestion lag; alert only newest completed minute; suppress by host + src_ip + exact-case user + auth_method for 10 minutes.
- **Known limitations:** Public-key success does not mean password was guessed. Same username and source may represent separate actors behind NAT.
- **Triage:** Inspect successful auth method, authorized key or password use, session ID, source and subsequent sudo activity.
- **Response:** Preserve the related raw events and timeline; escalate only after confirming the activity is unauthorized.
