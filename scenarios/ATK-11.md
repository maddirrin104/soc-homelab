# S11 — RCE and Command Injection — Synthetic Request Receipt Control

## 2. Objective and threat context

Measure whether a request to a static fixture reaches Ubuntu and receives its pre-created marker. Offline evidence can be assessed for RCE-related alert coverage; the live service cannot execute incoming input. Status: **UNTESTED**. Do not interpret the synthetic marker as an ET Open detection.

## 3. MITRE ATT&CK mapping

T1190 and T1059 are investigation context. T1059 would require actual interpreter execution evidence; this test should produce none.

## 4. Network attack path

Kali 192.168.1.103 → OPNsense (WAN 192.168.1.100; DMZ gateway 10.10.10.1) → Ubuntu DMZ 10.10.10.2:18080/TCP, with a routed return path. Confirm the sensor's interface and NAT-stage tuple. Do not publish the listener beyond the existing lab path.

## 5. Source and target assets

Kali runs the client; Ubuntu serves the synthetic receipt; OPNsense captures/enforces; Splunk 192.168.1.101 receives available evidence. DC01 and WS01 are out of scope.

## 6. Prerequisites

An approved lab-only path and free fixture port, Ubuntu console access and permission to run a temporary nonprivileged process, EVE visibility, confirmed local SID ownership and console rollback for inline. Existing firewall policy must allow the fixture test before scoring it. Missing listener reachability blocks the comparison; it does not prove IPS enforcement.

## 7. Required tools

Ubuntu Python 3, ss, sha256sum and tee; Kali curl, ip and sha256sum; OPNsense Suricata and capture UI; Splunk Search. Optional read-only offline analysis uses Suricata and jq.

## 8. Lab environment preparation

**[UBUNTU DMZ — BASH]** Check dependencies and that port 18080 is unused. If a package is absent, provision it only from the approved lab package source; skip installation if already available. No vulnerable app or database is required.

~~~bash
command -v python3 ss sha256sum tee
ss -ltn 'sport = :18080'
# Optional dependency install if python3 is missing and the package source is approved:
# sudo apt install --no-install-recommends python3
~~~

**[UBUNTU DMZ — BASH]** Create a new user-owned staging directory with a web root containing only three inert files. The server runs in the foreground bound only to 10.10.10.2. The access log stays outside the web root. Keep this session open across the measured phases; stop with Ctrl+C.

~~~bash
fixture=$(mktemp -d)
if test -n "$fixture" && mkdir -- "$fixture/www"; then
  printf '%s\n' 'SOC-LAB S11 static receipt; no execution' > "$fixture/www/SOCLAB-S11"
  printf '%s\n' 'SOC-LAB benign health control' > "$fixture/www/health"
  cp -- "$fixture/www/SOCLAB-S11" "$fixture/www/SOCLAB-S11-extra"
  sha256sum -- "$fixture/www/SOCLAB-S11"
  printf 'Fixture root: %s\n' "$fixture"
  python3 -u -m http.server 18080 --bind 10.10.10.2 --directory "$fixture/www" 2>&1 | tee "$fixture/access.log"
fi
~~~

## 9. Applicable Suricata rulesets

ET Open review candidates: emerging-exploit, emerging-web_server, emerging-web_specific_apps and emerging-shellcode. See [ET inventory](../suricata/enabled-rulesets.md). None is expected to match the inert receipt merely because it belongs to a related case.

## 10. Signature discovery and verification

**[OPNSENSE]** Use command-injection or product-specific RCE keywords in the installed Rules UI to identify candidate vendor SID/revision for offline review. Do not assign a vendor SID without verifying its definition. The [local rule](../suricata/local.rules) proposes SID 1000911, rev 1: HTTP to the observed lab tuple, exact URI /SOCLAB-S11. Confirm it is free, loaded and scoped; the fixture marker is not an exploit signature.

## 11. Pre-flight checks

**[KALI — BASH]** Check the route, curl availability and one same-service benign control before timing any run. Expect HTTP 200 and prove the corresponding endpoint log entry.

~~~bash
command -v curl sha256sum
ip route get 10.10.10.2
curl -q --noproxy '*' --max-time 6 -fsS http://10.10.10.2:18080/health
~~~

**[OPNSENSE]** Confirm both directions, current mode, exact listener/tuple, effective rule changes and packet visibility. Align UTC clocks, note ingestion delay and predefine rollback thresholds. Use fresh connections, nonoverlapping UTC windows and fixed input/configuration except the authorized capture/action intervention.

## 12. Baseline test commands

**[KALI — BASH]** With no selected rule enforcing, open a fresh shell and create a unique local output directory for the run. Define this function once and keep its session open. It fetches only the published canary and reports HTTP status, bytes and latency. A matching digest is delivery evidence; a partial file is not successful delivery.

~~~bash
results=$(mktemp -d)
printf 'Kali run evidence: %s\n' "$results"
run_canary() {
  case "$1" in baseline|ids|ips) ;; *) return 2 ;; esac
  test -n "$results" && test -d "$results" || return 2
  date -u +%FT%TZ
  curl -q --noproxy '*' --max-time 6 -fsS -o "$results/$1.body" \
    -w 'HTTP=%{http_code} bytes=%{size_download} total_s=%{time_total}\n' \
    http://10.10.10.2:18080/SOCLAB-S11
  result=$?
  printf 'curl_exit=%s\n' "$result"
  if test -f "$results/$1.body"; then sha256sum -- "$results/$1.body"; fi
  return "$result"
}
run_canary baseline
~~~

Expect HTTP 200 and the Ubuntu reference hash. Match the one access log entry to the phase window before proceeding.

## 13. Passive IDS test commands

**[OPNSENSE]** Follow [Configuration A](../suricata/ids-configuration.md) with selected SID 1000911 at Alert. Verify the identical benign check and record the actual phase start and end. **[KALI — BASH]** Repeat without changing the input.

~~~bash
run_canary ids
~~~

Expect delivery with the same digest and a scoped EVE Alert; neither a match nor a failure to match implies exploitation.

## 14. Inline IPS configuration and test commands

**[OPNSENSE]** Follow [Configuration B](../suricata/ips-configuration.md) only if the inline path and rollback are verified. Promote only the matching local SID to Drop; confirm benign connectivity before and after. **[KALI — BASH]** Repeat in a new measured window.

~~~bash
run_canary ips
~~~

Expect no complete canary delivery and no corresponding Ubuntu request receipt if ingress was blocked. Prove the same attempt reached the enforcement point and failed to reach the server using local capture/receipt and verdict evidence, not just client error.

## 15. Expected network telemetry

Capture timestamps, interface, translated tuples, alert SID/rev/severity/action and verdict if present, with flow_id/tx_id if recorded and HTTP URI/method/status. An HTTP event generated before enforcement does not prove server receipt. Delayed flow summaries can fall outside the request phase; score with client/server clocks.

## 16. Expected endpoint telemetry

**[UBUNTU DMZ — BASH]** From a separate console, enter the fixture path printed during setup. Review endpoint receipt for baseline and IDS and verify the exact IPS window, using the known benign control to prove logging was active.

~~~bash
read -r -p 'Fixture root printed at setup: ' fixture
if test -f "$fixture/access.log"; then
  grep -F -- "GET /SOCLAB-S11 " "$fixture/access.log"
fi
~~~

**[UBUNTU DMZ — BASH]** Capture the service process and its parent/PID context before and after, optionally cross-checking the existing forwarded exec audit stream. The canary is created locally at setup; do not expect request-triggered execution.

~~~bash
ps -eo pid,ppid,comm,args | grep '[p]ython3 -u -m http.server 18080'
~~~

## 17. Splunk validation queries

**[SPLUNK — SPL]** Use the verified absolute case window and observed sensor tuple (replace the IP filter for documented NAT). Review raw EVE with the selected SID and marker, then use [phase comparison](../suricata/spl/ids-ips-comparison.spl), whose phase is assigned from run times. Compare alert and HTTP events with the saved endpoint log by time, tuple and URI; use the [flow query](../suricata/spl/flow-investigation.spl) for same-sensor flow/transaction identifiers. Do not assume Ubuntu access logs are indexed.

~~~spl
index=idps
| spath
| where src_ip="192.168.1.103" AND dest_ip="10.10.10.2" AND dest_port=18080
| eval sid=tonumber('alert.signature_id'), uri='http.url'
| where (event_type="alert" AND sid=1000911) OR (event_type="http" AND uri="/SOCLAB-S11")
| table _time _indextime event_type host flow_id tx_id src_ip src_port dest_ip dest_port uri http.status sid alert.signature alert.rev alert.action verdict.action _raw
| sort 0 +_time
~~~

## 18. Positive test

Use the same exact request from section 12 in all three phases. Validate baseline delivery against the reference hash, Alert with delivery in passive IDS and non-delivery only when supported by inline evidence.

## 19. Negative test

**[KALI — BASH]** Repeat the identical normal request around each case. Expect HTTP 200, endpoint receipt and no selected marker SID. Record unrelated rule matches instead of suppressing them.

~~~bash
curl -q --noproxy '*' --max-time 6 -fsS \
  -w '\nHTTP=%{http_code} total_s=%{time_total}\n' http://10.10.10.2:18080/health
~~~

## 20. Boundary test

**[KALI — BASH]** The suffix changes the URI but the fixture serves identical bytes. Expect HTTP 200 and no 1000911 match, including inline. This checks match specificity, not evasion.

~~~bash
curl -q --noproxy '*' --max-time 6 -fsS \
  -w '\nHTTP=%{http_code} total_s=%{time_total}\n' http://10.10.10.2:18080/SOCLAB-S11-extra
~~~

## 21. False positive assessment

Log observed unintended alerts or blocks on health and the suffix control. Attribute by SID/phase and record benign-case denominator; a few controls do not establish a production false-positive rate.

## 22. Performance assessment

Using the [metric protocol](../docs/idps-evaluation.md#performance-and-latency), compare equal observation windows, CPU/RAM, sensor capture deltas and health curl latency; record source and units. Do not report a blocked request timeout as benign latency.

## 23. Evidence collection

Use the [S11 template](../test-results/evidence/S11/test-log.md) to record UTC, tuple, route, EVE local/Splunk source, revision, before/after packet visibility, client bytes/digest/exit, endpoint access log and benign checks. Export the manual Splunk results to the phase CSV; preserve actual sanitized EVE in the matching JSON file.

**[UBUNTU DMZ — BASH]** After a run, export only scoped fixture/control entries to a private temporary file before teardown. Use the actual phase bounds to attribute rows and redact as needed. The [EVE export procedure](../suricata/README.md#export-observed-evidence) covers sensor and SIEM results.

~~~bash
read -r -p 'Fixture root printed at setup: ' fixture
if test -f "$fixture/access.log"; then
  export_log=$(mktemp)
  grep -E 'GET /(SOCLAB-S11(-extra)?|health) ' "$fixture/access.log" > "$export_log"
  printf 'Scoped log for review: %s\n' "$export_log"
fi
~~~

## 24. PASS/FAIL/BLOCKED criteria

Score IDS detection, IPS enforcement, endpoint protection (synthetic receipt only) and benign continuity independently using [criteria](../docs/idps-evaluation.md#scoring). For endpoint protection require baseline/IDS receipt plus independently corroborated inline non-delivery and healthy logging. FAIL means a valid executed test contradicts the claim; BLOCKED means a proven missing prerequisite; unrun is NOT_RUN or UNTESTED.

## 25. Troubleshooting

No baseline response: verify service bind, route and existing firewall pass before IPS. No SID: check loaded SID/rev, path/direction after NAT, exact normalized URI, decoding and selected action. EVE visible locally but not indexed: check forwarding, JSON envelope and live index. A timeout with no sensor evidence is inconclusive.

## 26. Cleanup and rollback

**[OPNSENSE]** Restore policy/mode/log settings and verify benign traffic. **[UBUNTU DMZ — BASH]** Stop the foreground fixture, preserve the actual access log, then remove only the exact files from the recorded run directory. Keep the Kali output with sanitized evidence or remove its three exact per-phase bodies after export.

~~~bash
# Run in the original fixture shell after stopping the listener.
if test -n "$fixture" && test -d "$fixture/www"; then
  rm -f -- "$fixture/www/SOCLAB-S11" "$fixture/www/SOCLAB-S11-extra" "$fixture/www/health" "$fixture/access.log"
  rmdir -- "$fixture/www" "$fixture"
fi
ss -ltn 'sport = :18080'
~~~

## 27. Known limitations

For process context, use the read-only process snapshot above and any existing approved exec audit feed. A snapshot is not exhaustive and no child process or remote marker creation is expected. Analyze a sanitized pre-existing capture only offline. Use the [offline signature procedure](../suricata/README.md#offline-signature-evaluation) for authorized existing evidence. Neither the local Alert or Drop nor an offline match establishes vulnerability or exploit prevention.

## 28. Related incident report

[IR-05 — Web Intrusion and IPS Prevention Investigation](../incident-reports/IR-05.md), template only.
