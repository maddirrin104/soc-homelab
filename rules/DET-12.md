# DET-12 — Suspicious HTTP Path Probing

- **Status:** UNTESTED
- **Version:** 1.1
- **Last tested:** Never; no live Splunk evidence is stored.
- **SPL:** [detections/network/DET-12.spl](../detections/network/DET-12.spl)
- **Severity:** medium
- **ATT&CK:** T1595.002 Vulnerability Scanning as context only. Mapping describes possible behavior, not proven intent.

## Objective and telemetry

Normalize URI path by stripping query/absolute URI host, URL decoding once and lowercasing; require three requests and two distinct sensitive paths per source/destination/5-minute bucket.

Required telemetry: Suricata EVE http events; existing suricata_ids index is unverified candidate.

Required or candidate extracted fields: event_type, http.url, src_ip, dest_ip, http.hostname, http.http_method, http.status, http.http_user_agent, dest_port, _time. Candidate mappings require live verification.

## Validation plan

- **Positive:** S08: request at least two of /.env, /wp-login.php, /admin three times in 5 minutes.
- **Negative:** Ordinary web paths; one isolated sensitive path.
- **Boundary and edge:** Query variants; absolute URL; percent encoding; double encoding; same target IP with multiple virtual hosts; bucket edge.
- **Expected output:** Sensitive paths, methods, status if present, Host headers, agents, ports, source/destination and first/last.
- **Observed output:** None recorded. Evidence: none.

## Operations

- **Schedule and suppression proposal:** Every 5 minutes; look back one closed 5-minute bucket plus 1-minute ingestion lag; suppress by src_ip + dest_ip for 15 minutes.
- **Known limitations:** Suricata HTTP visibility depends on monitored cleartext traffic; Host header is client supplied and not verified asset identity. 404 is not exploitation.
- **Triage:** Check web access logs if available, path/method/status, virtual host, source and whether any sensitive content was served.
- **Response:** Preserve the related raw events and timeline; escalate only after confirming the activity is unauthorized.
