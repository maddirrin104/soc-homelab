# DET-10 — Potential Multi-Port Scan

- **Status:** UNTESTED
- **Version:** 1.1
- **Last tested:** Never; no live Splunk evidence is stored.
- **SPL:** [detections/network/DET-10.spl](../detections/network/DET-10.spl)
- **Severity:** medium
- **ATT&CK:** T1046 Network Service Discovery. Mapping describes possible behavior, not proven intent.

## Objective and telemetry

TCP pass/block/reject filterlog events; at least 10 distinct destination ports per source/destination in a fixed 5-minute bucket.

Required telemetry: OPNsense filterlog with confirmed parsed transport/IP/port/action/interface fields; source index unconfirmed.

Required or candidate extracted fields: src_ip/src, dest_ip/dest, dest_port/dst_port/dport, protocol/proto, action/pf_action, interface/iface, _time. Candidate mappings require live verification.

## Validation plan

- **Positive:** S07: limited TCP port range across at least 10 logged destination ports.
- **Negative:** Routine connection to one or two ports.
- **Boundary and edge:** Bucket boundary; IPv6; NAT before/after firewall; UDP; duplicate packets; action/interface extraction mismatches.
- **Expected output:** Source/destination IP, unique ports, packet count, actions, interfaces, first/last.
- **Observed output:** None recorded. Evidence: none.

## Operations

- **Schedule and suppression proposal:** Every 5 minutes; look back one closed 5-minute bucket plus 1-minute ingestion lag; suppress by src_ip + dest_ip for 15 minutes.
- **Known limitations:** Parser and exact field semantics must be verified on raw local events; blocked logs do not prove reachability. Fixed buckets can split a scan.
- **Triage:** Inspect raw filterlog CSV, interface/direction/action/protocol, routing/NAT and destination-port list.
- **Response:** Preserve the related raw events and timeline; escalate only after confirming the activity is unauthorized.
