# DET-08 — Multiple Failed SSH Logins

- **Status:** UNTESTED
- **Version:** 1.1
- **Last tested:** Never; no live Splunk evidence is stored.
- **SPL:** [detections/linux/DET-08.spl](../detections/linux/DET-08.spl)
- **Severity:** medium
- **ATT&CK:** T1110.001 Password Guessing. Mapping describes possible behavior, not proven intent.

## Objective and telemetry

Third failure in rolling 5 minutes for exact-case username + source IP + host.

Required telemetry: Ubuntu sshd failure messages; index and sourcetype unconfirmed.

Required or candidate extracted fields: _raw with Failed password for, username, source IP and source port; host, _time. Candidate mappings require live verification.

## Validation plan

- **Positive:** S06: three failed passwords for one exact-case username/source.
- **Negative:** Two failures; failures against a different username case.
- **Boundary and edge:** Exactly 5 minutes; invalid user phrase; IPv6; journal vs auth.log; NAT.
- **Expected output:** Trigger event, exact-case user, src_ip, dest_host, event_count=3, first_seen and last_seen.
- **Observed output:** None recorded. Evidence: none.

## Operations

- **Schedule and suppression proposal:** Every minute; look back 6 minutes; suppress by host + src_ip + exact-case user for 5 minutes.
- **Known limitations:** No confirmed narrow index or source yet; password-only and sshd-format dependent. NAT can merge sources.
- **Triage:** Inspect sshd message, source, username, sshd instance and successful attempts nearby.
- **Response:** Preserve the related raw events and timeline; escalate only after confirming the activity is unauthorized.
