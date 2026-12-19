# S08 — HTTP Path Probing and Suricata IDS Validation

## 2. Objective

Validate two independent EVE feeds: DET-11 matches a documented synthetic HTTP alert, and DET-12 counts multiple distinct normalized paths in HTTP transaction logs.

## 3. Target detection rules

[DET-11 SPL](../detections/network/DET-11.spl) ([metadata](../rules/DET-11.md)) and [DET-12 SPL](../detections/network/DET-12.spl) ([metadata](../rules/DET-12.md)).

## 4. MITRE ATT&CK mapping

DET-12: T1595.002 — Vulnerability Scanning as context for repeated path probes, not exploitation. DET-11 is a synthetic ingestion/pipeline test with no ATT&CK claim.

## 5. Source and target assets

Kali (192.168.1.103) to the lab web fixture on Ubuntu DMZ (10.10.10.2). OPNsense (192.168.1.100 WAN, 10.10.10.1 DMZ gateway) must monitor the routed traffic with Suricata. Splunk is 192.168.1.101.

## 6. Prerequisites

Verify an existing approved cleartext HTTP listener and fixture paths with no sensitive data or side effects. Confirm Suricata observes the selected interface, emits the necessary EVE types and Splunk indexes them in idps. For DET-11, also verify SID 1000001 is active and its origin and exact trigger are known. TLS or a virtual host may alter visibility; do not change inspection or downgrade TLS to run a test against a non-fixture service.

## 7. Required tools

Kali Bash/curl, the OPNsense Suricata administration and logs UI, and Splunk Search and alert history. Existing Ubuntu web access logs are optional corroboration.

## 8. Pre-flight checks

- Confirm source, route, NAT stage, destination port and Host header from a known benign request and matching sensor traffic. Verify the fixture owner's approval of the inert marker URI and two test-only paths under /admin. Do not query a real admin endpoint, secret file or application endpoint.
- On OPNsense, inspect the **active** Suricata rules for SID 1000001. Record its provider/local file, revision, message, exact scope and trigger, interface and that it is enabled. An EVE row with that SID does not prove provenance. If the SID is unrelated, unknown or conflicting, do not overwrite or trigger it. Score DET-11 separately as BLOCKED if the approved synthetic rule is unavailable; DET-12 can still be tested.
- Confirm both EVE event types, timestamps and extracted fields using section 11. Configure test timing for a clean five-minute EVE HTTP bucket, and confirm the marker will not contaminate the DET-12 path set.

## 9. Attack simulation procedure

**OPNsense / Suricata administration UI** (optional setup, only when SID 1000001 is unused). An authorized administrator may use the installation's supported local/custom rule mechanism to install the following temporary **alert-only** rule. Do not edit a generated ruleset or replace an existing SID. The example assumes the sensor actually sees these addresses and TCP port 80; use only the confirmed lab tuple/port. Record the prior rule state, validate the ruleset with the deployment's configuration check, activate only the scoped test rule and confirm the loaded SID/revision. If activation would require changing existing firewall policy or an unsupported mechanism, stop and record the blocker. The rule is an exact inert URI marker, not a signature for exploitation.

~~~suricata
alert http 192.168.1.103 any -> 10.10.10.2 80 (msg:"SOC-LAB synthetic HTTP marker"; flow:established,to_server; http.uri; content:"/soclab-ids-1000001"; startswith; endswith; sid:1000001; rev:1;)
~~~

**Kali / Bash.** Set the already confirmed fixture port and Host header (the IP-based header, including the port when appropriate, or the verified lab virtual host). This block sends no traffic and is needed for either rule. The URL stays on the lab IP regardless of the Host header.

~~~bash
read -r -p 'Confirmed cleartext HTTP fixture port: ' http_port
read -r -p 'Confirmed lab HTTP Host header: ' http_host
base="http://10.10.10.2:$http_port"
~~~

**Kali / Bash, same session.** Once provenance is verified, send the single marker GET. This example is for the exact synthetic rule above; for an existing verified rule use only its documented benign equivalent. curl ignores local config and proxies, follows no redirects, prints only status and discards the body. Expect an HTTP status (possibly 404) and a Suricata EVE alert with SID 1000001, not an exploit result. Skip this request if DET-11 is blocked.

~~~bash
curl -q --noproxy '*' --max-time 5 -sS -o /dev/null -w '%{http_code}\n' -H "Host: $http_host" -- "$base/soclab-ids-1000001"
~~~

**Kali / Bash, same session.** Issue three GETs to two approved fixture paths in one five-minute bucket. Expect three HTTP transactions, not necessarily three HTTP 200 responses. Do not follow redirects or read responses for data.

~~~bash
curl -q --noproxy '*' --max-time 5 -sS -o /dev/null -w '%{http_code}\n' -H "Host: $http_host" -- "$base/admin/soclab-alpha"
curl -q --noproxy '*' --max-time 5 -sS -o /dev/null -w '%{http_code}\n' -H "Host: $http_host" -- "$base/admin/soclab-beta"
curl -q --noproxy '*' --max-time 5 -sS -o /dev/null -w '%{http_code}\n' -H "Host: $http_host" -- "$base/admin/soclab-alpha"
~~~

## 10. Expected endpoint telemetry

DET-11 needs EVE event_type=alert, numeric SID 1000001 and either app_proto=http or a non-null http.url on that **alert event**. Verify signature text, action and tuple; an alert without embedded URL can still match on app_proto. DET-12 needs EVE event_type=http with the source/destination and request URI. Inspect method, status if emitted, Host header, user agent, destination port and flow_id for corroboration. Web access logs can cross-check timestamps/status but are not an equivalent DET-12 input.

## 11. Splunk raw event verification queries

**Splunk / SPL.** Set a narrow absolute range including the entire relevant five-minute bucket(s). Display raw EVE for both input types. Do not require textual keywords in a sourcetype until the actual forwarding path is known.

~~~spl
index=idps
| spath
| where event_type="alert" OR event_type="http"
| sort 0 +_time
| table _time _indextime index sourcetype source host event_type _raw
~~~

**Splunk / SPL.** Check HTTP context on alert rows and normalized request paths on HTTP rows. Filter to the actual packet tuple when known. Verify exact names and values of the nested fields; a Suricata signature severity is different from result severity.

~~~spl
index=idps
| spath
| where event_type="alert" OR event_type="http"
| eval signature_id=tonumber('alert.signature_id'), request_uri='http.url'
| eval uri_path=replace(mvindex(split(request_uri,"?"),0),"(?i)^https?://[^/]+",""), normalized_path=lower(urldecode(uri_path))
| eval bucket_start=_time
| bin bucket_start span=5m
| table _time _indextime bucket_start host event_type flow_id src_ip src_port dest_ip dest_port app_proto signature_id alert.signature alert.category alert.severity alert.action request_uri normalized_path http.hostname http.http_method http.status http.http_user_agent
~~~

## 12. Detection verification

Run both linked searches unchanged. DET-11 is a single-event filter with no ordering or grouping: EVE alert, SID 1000001 and HTTP context. Expect an informational row with detection_id/name, _time, address/port tuple, app_proto, signature_id/name/category/severity, alert_action, http_path, detection_purpose=synthetic_pipeline_validation_only, signature_provenance=unverified, event_count=1 and first_seen/last_seen. Even after independently confirming provenance, preserve the SPL's literal value and record the evidence separately.

DET-12 strips the query and any leading HTTP(S) authority, URL-decodes once, lowercases and selects /.env, /.git, /wp-login.php, /admin, /phpmyadmin with the exact/subpath boundaries encoded in SPL. The fixture requests match only the /admin prefix. The fixed five-minute bucket groups by source/destination IP (not port or host header), and requires ≥3 matching events and ≥2 distinct normalized paths. Expect a medium row with detection_id/name, _time at bucket start, src_ip, dest_ip, dest_ports, event_count=3, unique_probe_paths=2 for the clean positive, sensitive_paths, http_methods, observed_statuses, http_host_headers, http_user_agents, first_seen/last_seen and MITRE ID/name.

## 13. Scheduled alert verification

Use the [scheduler and trigger procedure](README.md#scheduled-alert-verification). Proposed DET-11: every minute, earliest=-2m/latest=-1m, newest completed event minute, suppress 5m by signature_id/src_ip/dest_ip; informational result. DET-12: minute 1, 6, 11, etc., earliest=-6m/latest=-1m, previous complete bucket, suppress 15m by src_ip/dest_ip; medium result. Verify both scheduled SIDs and trigger records independently, regardless of static alert severity.

## 14. Positive test

Send the confirmed marker once for DET-11; verify one matching scoped EVE alert and scheduled occurrence. Send the three fixture requests for DET-12 separately; verify three qualifying EVE HTTP rows, two distinct paths, the aggregated rule output and its own scheduled occurrence.

## 15. Negative test

**Kali / Bash.** Send a confirmed ordinary fixture request in a clean bucket. Expect an EVE HTTP record without matching path or SID, and neither rule to match this control. If the verified ordinary URI is not /soclab-health, substitute its approved path.

~~~bash
curl -q --noproxy '*' --max-time 5 -sS -o /dev/null -w '%{http_code}\n' -H "Host: $http_host" -- "$base/soclab-health"
~~~

## 16. Boundary test

**Kali / Bash.** In a new clean bucket, send three variants of one normalized path. Append different query values to an inert fixture with no query-driven behavior. Expect three EVE HTTP rows but one normalized path, so no DET-12 row.

~~~bash
curl -q --noproxy '*' --max-time 5 -sS -o /dev/null -w '%{http_code}\n' -H "Host: $http_host" -- "$base/admin/soclab-alpha?case=1"
curl -q --noproxy '*' --max-time 5 -sS -o /dev/null -w '%{http_code}\n' -H "Host: $http_host" -- "$base/admin/soclab-alpha?case=2"
curl -q --noproxy '*' --max-time 5 -sS -o /dev/null -w '%{http_code}\n' -H "Host: $http_host" -- "$base/admin/soclab-alpha?case=3"
~~~

For DET-11, verify the exact marker's URI boundary using the same trusted fixture. **Kali / Bash** (for the exact example rule only): append a suffix to the inert marker. Expect an EVE HTTP transaction but no 1000001 alert from that rule. If the existing verified signature differs, use its documented safe nonmatching control instead. If an actual alert sample lacks http.url, also record whether app_proto alone satisfies DET-11; lack of both HTTP fields excludes it.

~~~bash
curl -q --noproxy '*' --max-time 5 -sS -o /dev/null -w '%{http_code}\n' -H "Host: $http_host" -- "$base/soclab-ids-1000001-other"
~~~

## 17. Evidence collection checklist

Save real evidence under **test-results/evidence/S08/**: **test-log.md**, **raw-event.json**, **detection-result.csv**, **triggered-alert.png**, **positive-test.csv**, **negative-test.csv**, and **boundary-test.csv**. Follow the [evidence checklist](README.md#evidence-collection-and-validation-checklist) for timestamps/time zone, observed source and target, test identity, search bounds, SPL revision, result counts, SID and evidence handling. Retain sanitized EVE alert/HTTP samples, the verified local SID provenance and revision, the observed interface/tuple, normalized paths, statuses, per-case timestamps/buckets and temporary rule rollback evidence.

## 18. PASS/FAIL/BLOCKED criteria

Score each rule separately. PASS: expected raw/manual cases, positive scheduled trigger and any needed rollback. FAIL: a proven eligible test or job disagrees with expectations. BLOCKED: absent fixture/visibility, unverified SID for DET-11, missing required EVE fields, or inaccessible trigger evidence. Unrun is UNTESTED.

## 19. Troubleshooting

- No EVE: verify monitored interface, NAT tuple, cleartext visibility, EVE event type enablement, forwarding and actual index. A firewall pass or HTTP status does not prove a sensor event exists.
- Raw without a match: inspect numeric SID and alert-event HTTP metadata for DET-11; confirm HTTP event type, normalized path and per-bucket count/distinct paths for DET-12. Account for NAT and host-header grouping.
- Manual match without alert: compare saved search index/version, full scheduling window, result gating, ingestion delay and throttling via the [scheduler checklist](README.md#scheduled-alert-verification). A 404 or IDS match is never evidence of exploitation.

## 20. Cleanup and rollback

The requests do not change the fixture. If the temporary custom rule was installed for this run, use the same approved OPNsense rule-management UI to remove/disable **only** this run's exact definition, validate and apply the restored ruleset, then confirm the active SID and EVE configuration are back to their recorded pre-run state. Leave existing signatures, firewall rules and logs untouched.

## 21. Related incident report

[IR-04](../incident-reports/IR-04.md) — future DMZ review using independently corroborated SSH, firewall and IDS evidence.
