# DET-01 — Multiple Failed Windows Logons

- **Status:** UNTESTED
- **Version:** 1.1
- **Last tested:** Never; no live Splunk evidence is stored.
- **SPL:** [detections/windows/DET-01.spl](../detections/windows/DET-01.spl)
- **Severity:** medium
- **ATT&CK:** T1110.001 Password Guessing. Mapping describes possible behavior, not proven intent.

## Objective and telemetry

Third 4625 in rolling 5 minutes for normalized domain/user + source IP + event host. One result at threshold crossing.

Required telemetry: Windows Security 4625 on authenticating host; existing windows index candidate.

Required or candidate extracted fields: TargetUserName, TargetDomainName, IpAddress, Computer/host, _time; fallbacks Account_Name, Account_Domain, Source_Network_Address, src. Candidate mappings require live verification.

## Validation plan

- **Positive:** S01: three failures for one account/source/target within 5 minutes.
- **Negative:** Two failures; failures for different accounts or target hosts.
- **Boundary and edge:** Exactly 5-minute spacing; mixed domain formats; missing domain/IP; ties and late events.
- **Expected output:** The triggering event time; src_ip, dest_host, user, event_count=3, first_seen, last_seen, logon_types.
- **Observed output:** None recorded. Evidence: none.

## Operations

- **Schedule and suppression proposal:** Every minute; look back 6 minutes; suppress by user + src_ip + dest_host for 5 minutes after first alert.
- **Known limitations:** Domain missing can merge same-named accounts; a sprayed attack across accounts is outside this rule. NAT can merge sources.
- **Triage:** Check status/substatus, logon type, target account, host, source IP and neighboring 4625/4624. Confirm whether the account is local or domain.
- **Response:** Preserve the related raw events and timeline; escalate only after confirming the activity is unauthorized.
