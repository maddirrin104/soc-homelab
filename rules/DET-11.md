# DET-11 — Suricata HTTP Probe IDS Alert

- **Status:** UNTESTED
- **Version:** 1.1
- **Last tested:** Never; no live Splunk evidence is stored.
- **SPL:** [detections/network/DET-11.spl](../detections/network/DET-11.spl)
- **Severity:** informational
- **ATT&CK:** No ATT&CK claim from a synthetic marker alone; T1595.002 only after real probe context. Mapping describes possible behavior, not proven intent.

## Objective and telemetry

Match existing candidate test signature ID 1000001 in HTTP context and label as a pipeline validation search with unverified signature provenance.

Required telemetry: Suricata EVE alert; existing suricata_ids index and signature ID 1000001 are unverified candidates.

Required or candidate extracted fields: event_type, alert.signature_id, alert.signature, alert.category, alert.severity, alert.action, app_proto or http.url, src_ip, dest_ip, _time. Candidate mappings require live verification.

## Validation plan

- **Positive:** S08: trigger the configured lab test signature and verify EVE alert.
- **Negative:** Ordinary HTTP request with no matching signature.
- **Boundary and edge:** Signature absent or reassigned; app_proto missing; HTTP over TLS; interface blind spot.
- **Expected output:** EVE signature, action, network tuple, HTTP path and detection purpose and unverified signature provenance.
- **Observed output:** None recorded. Evidence: none.

## Operations

- **Schedule and suppression proposal:** Every minute; look back 2 minutes with 1-minute ingestion lag; suppress by signature_id + src_ip + dest_ip for 5 minutes.
- **Known limitations:** This is pipeline validation only. It cannot establish real HTTP threat detection until the actual signature and payload are inspected.
- **Triage:** Confirm signature file and SID, EVE event, monitored interface, packet path and whether the alert was synthetic.
- **Response:** Preserve the related raw events and timeline; escalate only after confirming the activity is unauthorized.
