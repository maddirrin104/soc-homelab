# S07 — Controlled TCP Port Discovery

## 2. Objective

Verify that at least ten distinct logged TCP destination ports for one source/destination tuple inside a single fixed five-minute bucket produce DET-10.

## 3. Target detection rules

[DET-10 SPL](../detections/network/DET-10.spl) and [rule metadata](../rules/DET-10.md).

## 4. MITRE ATT&CK mapping

T1046 — Network Service Discovery. Firewall logs are packet observations, not evidence of open ports or successful connections.

## 5. Source and target assets

Kali (192.168.1.103) to Ubuntu DMZ (10.10.10.2) via OPNsense (WAN 192.168.1.100, DMZ gateway 10.10.10.1). Splunk is 192.168.1.101. Record observed address pairs at the logging interface, which may differ because of NAT.

## 6. Prerequisites

Approved routed lab path and existing OPNsense filterlog for the selected interface, parsed TCP fields forwarded to Splunk, and approval for the exact test port set. The example uses 22001–22010; confirm only those reserved lab ports are in scope and are not used by a sensitive service. They need not be open if the firewall logs the attempts.

## 7. Required tools

Kali Bash, Nmap TCP connect and nc for a one-port baseline; OPNsense firewall log view; Splunk Search and alert history.

## 8. Pre-flight checks

**Kali / Bash.** Read the route for the single target. Expect the intended Kali source; confirm OPNsense actually observes the path in its live filterlog view. Verify no firewall rule changes are needed. Determine bucket edges from Splunk's _time and measured ingestion lag. Make sure no other traffic for that pair is driving port counts in the chosen bucket.

~~~bash
ip route get 10.10.10.2
~~~

## 9. Attack simulation procedure

**Kali / Bash.** Run once just after the start of a clean five-minute bucket. This makes ordinary TCP connect attempts against exactly ten approved ports on one lab host, with DNS and host-discovery probes disabled, no scan scripts or service/version probes. A port may be open, closed or filtered. Expect OPNsense to log a distinct destination port for each attempted port if the path and rule logging work; do not equate Nmap's output with the firewall's count.

~~~bash
nmap -sT -n -Pn --max-retries 0 --host-timeout 30s -p 22001-22010 10.10.10.2
~~~

## 10. Expected endpoint telemetry

OPNsense filterlog events (raw CSV and parsed tuple) with src/dest address, destination port, TCP transport, action (pass, block or reject), interface and _time. Several packets, actions or interface observations for one port contribute only one distinct port. An endpoint service log is not required and will be absent for traffic blocked upstream.

## 11. Splunk raw event verification queries

**Splunk / SPL.** Set the picker to the complete case bucket(s). Verify OPNsense filterlog messages and the actual index/sourcetype/source. Match the raw CSV to the parsed port direction and interface.

~~~spl
index=firewall filterlog
| table _time _indextime index sourcetype source host _raw
~~~

**Splunk / SPL.** Inspect normalized fields for the **observed** source/destination pair. Compare the port list and parser fields to the original packet records; confirm transport reports tcp (not numeric 6), the action is admitted, and firewall_interface is present.

~~~spl
index=firewall filterlog
| eval src_ip=coalesce(src_ip,src), dest_ip=coalesce(dest_ip,dest), destination_port=tonumber(coalesce(dest_port,dst_port,dport))
| eval firewall_action=lower(coalesce(action,pf_action)), firewall_interface=coalesce(interface,iface), transport=lower(coalesce(protocol,proto))
| where src_ip="<OBSERVED_SOURCE_IP>" AND dest_ip="<OBSERVED_DESTINATION_IP>"
| eval bucket_start=_time
| bin bucket_start span=5m
| sort 0 +_time
| table _time _indextime bucket_start host src_ip dest_ip destination_port protocol proto transport firewall_action firewall_interface _raw
~~~

## 12. Detection verification

Run [DET-10](../detections/network/DET-10.spl) unchanged across the full bucket. Eligible records need both addresses, numeric destination port 1–65535, TCP, accepted action and non-null interface. SPL groups by fixed five-minute _time, src_ip and dest_ip; actions and interfaces are aggregated, not keys. No event order is required. Expect one scoped medium row with detection_id/name, severity, bucket-start _time, source/destination, event_count (logged packets), unique_dest_ports (10 in a clean positive), destination_ports, firewall_actions, firewall_interfaces, first_seen/last_seen and MITRE ID/name.

## 13. Scheduled alert verification

Use the [scheduler and trigger procedure](README.md#scheduled-alert-verification). Proposed: run at minute 1, 6, 11, etc. (cron 1-59/5), earliest=-6m/latest=-1m, for the preceding complete five-minute bucket, throttle 15m by src_ip/dest_ip. Expect a medium result. Verify the job's actual dispatch bounds and bucket coverage; a missed or partial bucket is not equivalent to the wide manual search.

## 14. Positive test

Run the ten-port command once. Confirm ten distinct **eligible logged** destination ports for the observed pair in one bucket and one matching SPL row. Capture the scheduled occurrence. If fewer than ten ports are logged, record the missing firewall coverage rather than widening the scan.

## 15. Negative test

**Kali / Bash.** In a clean bucket, make one ordinary connection check to an already confirmed service port, for example the approved SSH listener from S06. Expect one eligible destination port in OPNsense logs (possibly several packets), and no DET-10 match.

~~~bash
read -r -p 'Confirmed ordinary service TCP port on Ubuntu DMZ: ' test_port
nc -vz -w 3 10.10.10.2 "$test_port"
~~~

## 16. Boundary test

**Kali / Bash.** Run the first five-port set while enough time remains for the packets to land before the bucket boundary. Expect five eligible logged ports in the first bucket.

~~~bash
nmap -sT -n -Pn --max-retries 0 --host-timeout 30s -p 22001-22005 10.10.10.2
~~~

**Kali / Bash.** Wait for the next bucket, then run the second five-port set. Confirm five ports in this bucket and no result in either bucket despite ten ports overall. Verify firewall timestamps rather than relying on the operator's wall clock. If background traffic reaches the threshold separately, use a new clean window or mark the case inconclusive.

~~~bash
nmap -sT -n -Pn --max-retries 0 --host-timeout 30s -p 22006-22010 10.10.10.2
~~~

## 17. Evidence collection checklist

Save real evidence under **test-results/evidence/S07/**: **test-log.md**, **raw-event.json**, **detection-result.csv**, **triggered-alert.png**, **positive-test.csv**, **negative-test.csv**, and **boundary-test.csv**. Follow the [evidence checklist](README.md#evidence-collection-and-validation-checklist) for timestamps/time zone, observed source and target, test identity, search bounds, SPL revision, result counts, SID and evidence handling. Save the attempted and eligible logged port lists separately, the logged tuple/NAT stage, actions, interfaces, bucket boundaries and packet/distinct-port counts.

## 18. PASS/FAIL/BLOCKED criteria

PASS: expected logged thresholds and non-matches, scheduled positive and confirmed no scope expansion. FAIL: a case with confirmed eligible packets or an eligible scheduled run contradicts the expected result. BLOCKED: path, logging slice, parser fields or trigger evidence unavailable. Unrun is UNTESTED.

## 19. Troubleshooting

- No filterlog: check route, return path, logged rule and monitored interface; a packet can reach Ubuntu without that rule producing a usable record.
- Raw without a match: check protocol label versus number, port mapping (destination, not source), action/interface, NAT splitting and bucket edges. Some packets or packets on multiple interfaces can duplicate a destination port.
- Manual match without trigger: inspect cron offset, full-bucket coverage, indexing delay and throttle via the [scheduler checklist](README.md#scheduled-alert-verification).

## 20. Cleanup and rollback

The clients exit after their checks; they create no service, policy or firewall changes. Confirm no test command remains running. Leave the filterlog and counters intact for evidence.

## 21. Related incident report

[IR-04](../incident-reports/IR-04.md) — future DMZ authentication and network review.
