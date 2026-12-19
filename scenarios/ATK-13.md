# S13 — Command and Control and Data Exfiltration — Synthetic Outbound Transport Control

## 2. Objective and threat context

Measure outbound HTTP visibility and enforcement using a fixed lab marker and synthetic bytes. The receiver cannot issue commands, returns fixed responses, stores no body and accepts no real data. Status: **UNTESTED**.

## 3. MITRE ATT&CK mapping

T1071.001 (Web Protocols) and T1041 (Exfiltration Over C2 Channel) are contextual. This is authorized delivery of dummy data, not a C2 channel or exfiltration incident.

## 4. Network attack path

WS01 10.10.20.3 → GOAD gateway 10.10.20.1 → OPNsense WAN 192.168.1.100 → Kali 192.168.1.103:18081/TCP. Verify both directions at the GOAD interface and note possible SNAT before Kali. Do not infer public Internet coverage.

## 5. Source and target assets

WS01 local legitimate console sends the test; Kali is a fixed receiver; OPNsense enforces; Splunk 192.168.1.101 receives available evidence. DC01 is out of scope.

## 6. Prerequisites

An approved existing route/pass policy, free Kali port 18081, exact verified peer IP at the receiver, EVE collection and console rollback for inline. Do not widen any outbound policy or record real data.

## 7. Required tools

Kali Bash, Python 3, ss, tee; WS01 PowerShell and curl.exe; OPNsense capture/rule views and Splunk. Existing Sysmon Event 3 or Security 5156 is optional corroboration.

## 8. Lab environment preparation

**[KALI — BASH]** Check dependencies and port. Install a missing dependency only from the approved lab package source.

~~~bash
command -v python3 ss tee
ss -ltn 'sport = :18081'
# Optional if missing and approved: sudo apt install --no-install-recommends python3
~~~

**[KALI — BASH]** Start a foreground receiver bound only to the lab IP. Enter WS01's confirmed peer IP as it appears at Kali (direct or the approved OPNsense SNAT address). The receiver logs only successfully validated canary bytes and the ordinary health check. It neither saves payloads nor executes input.

~~~bash
read -r -p 'Verified WS01 peer IP at receiver: ' peer
receiver_log=$(mktemp)
printf 'Receiver log: %s\n' "$receiver_log"
python3 -u - "$peer" 2>&1 <<'PY' | tee "$receiver_log"
from datetime import datetime, timezone
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
from ipaddress import IPv4Address
import sys

ALLOWED_PEER = str(IPv4Address(sys.argv[1]))
CANARY = b"SOCLAB-S13 canary\n"
ALLOWED_POST = {"/SOCLAB-S13", "/SOCLAB-S13-extra"}

class Receiver(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(4)

    def log_message(self, format, *args):
        pass

    def respond(self, code):
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def permitted(self):
        if self.client_address[0] != ALLOWED_PEER:
            self.respond(403)
            return False
        return True

    def do_GET(self):
        if not self.permitted():
            return
        if self.path == "/health":
            print(f"{datetime.now(timezone.utc).isoformat()} health peer={self.client_address[0]}")
            self.respond(204)
        else:
            self.respond(404)

    def do_POST(self):
        if not self.permitted():
            return
        if self.path not in ALLOWED_POST:
            self.respond(404)
            return
        if self.headers.get("Transfer-Encoding") or self.headers.get_all("Content-Length") != [str(len(CANARY))]:
            self.respond(400)
            return
        try:
            body = self.rfile.read(len(CANARY))
        except TimeoutError:
            self.respond(408)
            return
        if body != CANARY:
            self.respond(400)
            return
        print(f"{datetime.now(timezone.utc).isoformat()} peer={self.client_address[0]} "
              f"uri={self.path} accepted_bytes={len(body)} sha256={sha256(body).hexdigest()}")
        self.respond(204)

with HTTPServer(("192.168.1.103", 18081), Receiver) as server:
    server.serve_forever()
PY
~~~

**[WS01 — POWERSHELL]** Create a temporary file with deterministic synthetic bytes and record its hash. Keep this session open for the phases.

~~~powershell
Get-Command curl.exe -ErrorAction Stop
$canary = New-TemporaryFile
[IO.File]::WriteAllBytes($canary.FullName,[Text.Encoding]::ASCII.GetBytes("SOCLAB-S13 canary" + [char]10))
Get-Item -LiteralPath $canary.FullName | Select-Object Name,Length
Get-FileHash -LiteralPath $canary.FullName -Algorithm SHA256
~~~

## 9. Applicable Suricata rulesets

ET Open emerging-malware, emerging-dns, emerging-hunting and botcc.rules are contextual candidates. No DNS test is performed and a private lab peer is not a reputation hit. See [ET inventory](../suricata/enabled-rulesets.md).

## 10. Signature discovery and verification

**[OPNSENSE]** Verify any vendor candidate against the actual installed category and SID/rev. Confirm [local SID 1000913 rev 1](../suricata/local.rules) is free and matches the exact path and GOAD-side tuple. It is not a generic transfer or C2 signature.

## 11. Pre-flight checks

**[WS01 — POWERSHELL]** Confirm route/listener and expected peer with a health request. Expect HTTP 204 and a receiver health event. Align clocks and verify EVE visibility and console rollback.

~~~powershell
Test-NetConnection -ComputerName 192.168.1.103 -Port 18081
curl.exe -q --noproxy '*' --max-time 6 -fsS -o NUL -w 'HTTP=%{http_code} total_s=%{time_total}\n' http://192.168.1.103:18081/health
~~~

## 12. Baseline test commands

**[WS01 — POWERSHELL]** With no selected Drop, define a one-shot sender. Invoke it three times manually with five seconds between attempts for the periodic trial; use the same count and spacing in every phase. There is no background scheduler. Expect HTTP 204 and an exact receiver count/hash for each request.

~~~powershell
function Send-S13Canary {
    if (-not (Test-Path -LiteralPath $canary.FullName -PathType Leaf)) { throw 'Missing canary.' }
    [datetime]::UtcNow.ToString('o')
    $curlArgs = @('-q','--noproxy','*','--http1.1','--max-time','4','-fsS','-o','NUL','-w','HTTP=%{http_code} upload=%{size_upload} total_s=%{time_total}\n','-H','Expect:','-H','Content-Type: application/octet-stream','--data-binary',"@$($canary.FullName)",'http://192.168.1.103:18081/SOCLAB-S13')
    curl.exe @curlArgs
    "curl_exit=$LASTEXITCODE"
}
Send-S13Canary
~~~

## 13. Passive IDS test commands

**[OPNSENSE]** Follow [Configuration A](../suricata/ids-configuration.md); set only the candidate marker to Alert for this test, without weakening existing controls. **[WS01 — POWERSHELL]** Repeat with the same count/spacing in a clean window.

~~~powershell
Send-S13Canary
~~~

Expect Alert and intact receiver delivery. Count received requests separately from alert records.

## 14. Inline IPS configuration and test commands

**[OPNSENSE]** Follow the [inline procedure](../suricata/ips-configuration.md) and Drop only the verified marker SID. Run benign checks before and after. **[WS01 — POWERSHELL]** Repeat the same trial.

~~~powershell
Send-S13Canary
~~~

Compare attempts, forwarding across the selected interface, verdict and exact receiver logs. No receiver acceptance is the proposed synthetic protection result, not proof of generic exfiltration protection or zero partial bytes on the wire.

## 15. Expected network telemetry

HTTP URI/method/status if logged, observed addresses and ports (including NAT stage), alert SID/rev/action/verdict and flow counters. EVE flow bytes include protocol traffic; do not treat them as receiver-accepted data bytes.

## 16. Expected endpoint telemetry

WS01 console output and optional existing Sysmon 3/5156 network telemetry; Kali health, timestamped successful receiver count and hash. **[KALI — BASH]** From another terminal review the known log; distinguish phase and exact URI from the suffix control.

~~~bash
read -r -p 'Receiver log path printed at startup: ' receiver_log
if test -f "$receiver_log"; then grep -F -- 'accepted_bytes=' "$receiver_log"; fi
~~~

## 17. Splunk validation queries

**[SPLUNK — SPL]** Set the verified absolute window and adjust the filter only to the observed EVE addresses. Correlate with Kali's acceptance log and WS01 network records by time, tuple and direction. Use [phase comparison](../suricata/spl/ids-ips-comparison.spl) separately.

~~~spl
index=idps
| spath
| where src_ip="10.10.20.3" AND dest_ip="192.168.1.103" AND dest_port=18081
| eval sid=tonumber('alert.signature_id')
| where sid=1000913 OR event_type="http" OR event_type="flow"
| table _time _indextime host flow_id tx_id event_type src_ip src_port dest_ip dest_port http.url alert.signature alert.rev alert.action verdict.action flow.bytes_toserver _raw
~~~

**[SPLUNK — SPL]** Inspect existing network events if collected; verify ports/process against observed fields, not a same-name Windows flow ID.

~~~spl
index=windows host="<OBSERVED_WS01_SPLUNK_HOST>"
((source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" OR source="WinEventLog:Microsoft-Windows-Sysmon/Operational") EventCode=3
 OR (source="XmlWinEventLog:Security" OR source="WinEventLog:Security") EventCode=5156)
| table _time EventCode host Image Application SourceIp SourceAddress SourcePort DestinationIp DestAddress DestinationPort DestPort ProcessGuid _raw
~~~

## 18. Positive test

Send the fixed canary and compare SHA-256 plus accepted bytes in every phase. For a valid blocked trial prove the request reached the enforcement point while the receiver did not confirm full acceptance.

## 19. Negative test

**[WS01 — POWERSHELL]** Verify the ordinary health request in each phase. Expect 204, receiver health and no marker SID.

~~~powershell
curl.exe -q --noproxy '*' --max-time 6 -fsS -o NUL -w 'HTTP=%{http_code} total_s=%{time_total}\n' http://192.168.1.103:18081/health
~~~

## 20. Boundary test

**[WS01 — POWERSHELL]** The explicit suffix URI accepts the same synthetic bytes without activating the exact URI rule. Expect 204 and no SID 1000913; use a separate interval so these receipts do not contaminate the positive count.

~~~powershell
$edgeArgs = @('-q','--noproxy','*','--http1.1','--max-time','4','-fsS','-o','NUL','-w','HTTP=%{http_code}\n','-H','Expect:','-H','Content-Type: application/octet-stream','--data-binary',"@$($canary.FullName)",'http://192.168.1.103:18081/SOCLAB-S13-extra')
curl.exe @edgeArgs
~~~

## 21. False positive assessment

Record unintended scoped drop/alerts on health and suffix controls plus denominator; unrelated alerts and synthetic success do not measure production C2 detection.

## 22. Performance assessment

Compare equal CPU/RAM/drop windows and benign latency using [metric protocol](../docs/idps-evaluation.md#performance-and-latency). Record actual request count and accepted bytes; do not use curl upload bytes as receiver receipt.

## 23. Evidence collection

Use [S13 templates](../test-results/evidence/S13/test-log.md) for UTC attempts, interface, SID/rev/action, before/after visibility, client output and receiver count/hash. Export sanitized EVE and manual SPL. Record missing data, not replacements.

**[KALI — BASH]** In the review terminal after confirming the receiver log, export only verified receipt records to a private copy; correlate the absolute phase windows before adding evidence. See the [common export](../suricata/README.md#export-observed-evidence) for EVE and SPL.

~~~bash
if test -n "$receiver_log" && test -f "$receiver_log"; then
  export_log=$(mktemp)
  grep -E 'uri=/SOCLAB-S13(-extra)? accepted_bytes=' "$receiver_log" > "$export_log"
  printf 'Scoped receiver receipt log: %s\n' "$export_log"
fi
~~~

## 24. PASS/FAIL/BLOCKED criteria

Use the [four independent outcomes](../docs/idps-evaluation.md#scoring). Synthetic endpoint protection needs valid baseline/IDS receipts plus corroborated live IPS non-acceptance and benign continuity. An eligible measured contradiction is FAIL; an established missing prerequisite is BLOCKED; unrun is NOT_RUN.

## 25. Troubleshooting

For 403, check the approved receiver peer against NAT; for absent SID, check packet path, exact URI, scope and loaded revision. Client timeout, HTTP 400 or missing receiver receipts during a failed health check are not evidence of enforcement.

## 26. Cleanup and rollback

**[OPNSENSE]** Restore prior policy, capture and logging settings. **[KALI — BASH]** Stop with Ctrl+C and preserve the actual receiver log outside serving processes; use ss to verify port 18081 is clear. **[WS01 — POWERSHELL]** Remove only this run's file and check that the stopped listener is no longer reachable.

~~~powershell
Remove-Item -LiteralPath $canary.FullName -ErrorAction Stop
Test-NetConnection -ComputerName 192.168.1.103 -Port 18081
~~~

## 27. Known limitations

The local SID tests a known cleartext URI, not encrypted traffic, arbitrary transfers, real C2 or malware. No user data is read. An alert or absence of receipt alone does not prove packet blocking.

## 28. Related incident report

[IR-06 — Network Intrusion and Post-Compromise Containment Investigation](../incident-reports/IR-06.md), template only.
