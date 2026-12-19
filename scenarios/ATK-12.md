# S12 — SMB Intrusion and Lateral Movement — Authenticated Share Control

## 2. Objective and threat context

Correlate an authorized read from a disposable SMB share with Windows auditing and Suricata. If a scoped share marker is visible, compare Alert with inline Drop while benign share access continues. Offline, evaluate signature recognition from an authorized existing capture; no SMB exploit or lateral movement is attempted. Status: **UNTESTED**.

## 3. MITRE ATT&CK mapping

T1021.002 is context for SMB-based lateral movement; the test uses a non-admin share and does not execute code, use admin shares or claim lateral movement. T1046 does not apply to a single known service check.

## 4. Network attack path

Kali 192.168.1.103 → OPNsense WAN 192.168.1.100 → GOAD interface/gateway 10.10.20.1 → WS01 10.10.20.3:445/TCP. Record both directions and sensor addresses. WS01 and DC01 are on the same subnet; this test demonstrates nothing about enforcement between them.

## 5. Source and target assets

Kali client; WS01 server and Security/Sysmon source; Splunk 192.168.1.101. Use the WS01 administrative console for setup only, a pre-existing non-admin authorized test account for reads, and no DC01 changes.

## 6. Prerequisites

Existing SMB2/3 listener and approved routed access, known SMB authentication requirements, share authorization and working logs, and temporary share setup permitted on WS01. If tree-connect names are encrypted or unsupported by the parser, leave protections unchanged and mark SID enforcement BLOCKED. Do not assume SMB is present or force a dialect downgrade.

## 7. Required tools

Windows PowerShell/SmbShare cmdlets, Event Viewer, Kali Bash with smbclient and sha256sum, OPNsense captures, Splunk, optional tshark and offline Suricata/jq.

## 8. Lab environment preparation

**[KALI — BASH]** Check dependencies; if missing, install only from the approved lab package source before testing.

~~~bash
command -v smbclient sha256sum
# Optional, only with an approved package source:
# sudo apt install --no-install-recommends smbclient
~~~

**[WS01 — POWERSHELL], elevated.** Verify existing listener and audit settings, then set up three temporary read-only shares with one canary each. Confirm no unrelated existing directory/share will be changed. If a setup step fails, record the subset created and use the rollback for that subset. Do not enable SMB, add firewall rules or modify protocol settings.

~~~powershell
Get-NetTCPConnection -State Listen -LocalPort 445
auditpol.exe /get /category:*
$identity = Read-Host 'Authorized SMB test identity in DOMAIN\User or HOST\User form'
$root = Join-Path $env:ProgramData 'SOCLAB_S12_fixture'
$names = @('SOCLAB_S12_CHECK','SOCLAB_S12_HEALTH','SOCLAB_S12_CHECK_EXTRA')
if (Test-Path -LiteralPath $root) { throw 'Fixture directory already exists.' }
if (Get-SmbShare | Where-Object { $_.Name -in $names }) { throw 'One of the lab share names already exists.' }
foreach ($name in $names) {
    $folder = Join-Path $root $name
    New-Item -ItemType Directory -Path $folder -ErrorAction Stop | Out-Null
    $file = Join-Path $folder 'canary.txt'
    Set-Content -LiteralPath $file -Value 'SOCLAB S12 canary' -Encoding Ascii -ErrorAction Stop
    New-SmbShare -Name $name -Path $folder -ReadAccess $identity -ErrorAction Stop | Out-Null
    Get-SmbShareAccess -Name $name
    Get-FileHash -LiteralPath $file -Algorithm SHA256
}
~~~

## 9. Applicable Suricata rulesets

ET Open emerging-netbios, emerging-rpc, emerging-exploit and emerging-scan are candidate categories. Live controls use no vendor attack signature assumption. See [ruleset inventory](../suricata/enabled-rulesets.md).

## 10. Signature discovery and verification

**[OPNSENSE]** Find documented SMB-related SID/revisions in the installed Rules view; validate relevant vendor SIDs only against existing authorized offline evidence. Proposed [local SID 1000912 rev 1](../suricata/local.rules) uses smb.share to match the reserved end of the marker share name. Confirm decoder support, SID availability, verified scope and effective action before use.

## 11. Pre-flight checks

**[KALI — BASH]** Confirm dependency and route before using a valid account. The shares must be reachable under the existing firewall policy. Verify audit success for Logon, File Share/Detailed File Share as applicable, and forwarding. Verify Security/Sysmon host and timestamp. Ask for no bad-password attempts; any unexpected 4625 is an investigation lead, not a success criterion.

~~~bash
ip route get 10.10.20.3
smbclient --version
~~~

If approved, inspect the existing packet capture at the correct interface using a tuple/port filter. On a restricted analysis station with tshark, the following **[KALI — BASH]** reads only SMB2/3 negotiation response summary fields from an authorized local capture. No packet dispatch or credential export.

~~~bash
read -r -p 'Authorized capture of the lab SMB negotiation: ' capture
tshark -n -r "$capture" -Y 'smb2.cmd == 0 && smb2.flags.response == 1' \
  -T fields -e frame.time_epoch -e ip.src -e ip.dst -e smb2.dialect
~~~

## 12. Baseline test commands

**[KALI — BASH]** In the same terminal for every phase, use the approved test credentials at the smbclient prompt. The command allows SMB2 or newer and saves only the known canary. Confirm the same negotiated dialect using the packet summary when available.

~~~bash
read -r -p 'Approved SMB test identity accepted by smbclient: ' identity
results=$(mktemp -d /tmp/soclab-s12.XXXXXXXX)
printf 'SMB evidence output: %s\n' "$results"
read_s12_share() {
  case "$1" in SOCLAB_S12_CHECK|SOCLAB_S12_HEALTH|SOCLAB_S12_CHECK_EXTRA) ;; *) return 2 ;; esac
  case "$2" in baseline|ids|ips|benign|boundary) ;; *) return 2 ;; esac
  test -n "$results" && test -d "$results" || return 2
  output="$results/$2-$1.txt"
  date -u +%FT%TZ
  smbclient "//10.10.20.3/$1" -U "$identity" --option='client min protocol=SMB2' -t 6 \
    -c "get canary.txt $output"
  result=$?
  printf 'smbclient_exit=%s\n' "$result"
  if test -f "$output"; then wc -c < "$output"; sha256sum -- "$output"; fi
  return "$result"
}
read_s12_share SOCLAB_S12_CHECK baseline
~~~

Expect a successful authenticated file read, reference SHA-256 and expected endpoint audit. Stop if the account cannot legitimately read this share in baseline.

## 13. Passive IDS test commands

**[OPNSENSE]** Follow [Configuration A](../suricata/ids-configuration.md), Alert only for the confirmed marker and observe the same decoded SMB route. **[KALI — BASH]** Repeat.

~~~bash
read_s12_share SOCLAB_S12_CHECK ids
~~~

Expect the canary digest and an alert if SMB tree connect is visible. Without that visibility, record protocol/endpoint observation separately and do not promote the SID.

## 14. Inline IPS configuration and test commands

**[OPNSENSE]** Follow [Configuration B](../suricata/ips-configuration.md); Drop only the verified synthetic share SID. Keep the same SMB settings, account and check. **[KALI — BASH]** Repeat the same read.

~~~bash
read_s12_share SOCLAB_S12_CHECK ips
~~~

Compare against endpoint share access and canary hash/bytes and confirmed before/after packet evidence. A prior 4624 may still occur: session authentication precedes tree connect. Confirm the separate benign share still works.

## 15. Expected network telemetry

TCP/445 conversation, negotiation when visible, SMB decoder identification and share-tree marker alert; app_proto, SID/rev/action/verdict and same-sensor flow_id where available. Packet summaries must exclude authentication material and private payloads.

## 16. Expected endpoint telemetry

**[WS01 — POWERSHELL]** Query the actual phase interval and record matched record IDs, SID/account context, source, share and relative path from the event details. Expect 4624 type 3 on the relevant authenticating host if recorded, 5140 on first share access if audited, 5145 for the canary-specific check if detailed auditing is enabled. Unexpected 4625 and optional Sysmon Event 3 are distinct evidence; 5145 authorization is not proof of successful file transfer.

~~~powershell
$from = [datetimeoffset]::Parse((Read-Host 'Phase start ISO 8601 with offset')).LocalDateTime
$to = [datetimeoffset]::Parse((Read-Host 'Phase end ISO 8601 with offset')).LocalDateTime
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,5140,5145; StartTime=$from; EndTime=$to} |
    Select-Object TimeCreated,Id,RecordId,Message
~~~

## 17. Splunk validation queries

**[SPLUNK — SPL]** Use an absolute phase window and compare Windows rows with the observed [EVE flow](../suricata/spl/flow-investigation.spl) and [alert](../suricata/spl/alert-inspection.spl). Correlate endpoint host, source IP/port where present, account, ShareName/RelativeTargetName and UTC; do not use a Suricata flow_id as a Windows join key.

~~~spl
index=windows (source="XmlWinEventLog:Security" OR source="WinEventLog:Security")
(EventCode=4624 OR EventCode=4625 OR EventCode=5140 OR EventCode=5145)
| eval observed_source=coalesce(IpAddress,Source_Network_Address), observed_host=coalesce(Computer,host)
| where observed_host="<OBSERVED_WS01_HOST>" AND observed_source="<OBSERVED_CLIENT_ADDRESS>"
| table _time EventCode observed_host observed_source IpPort LogonType TargetUserName SubjectUserName TargetLogonId SubjectLogonId ShareName RelativeTargetName _raw
~~~

Check Sysmon Operational Event 3 by verified WS01 host/tuple if collected; note when absent. The existing DET-02 correlation is not expected to fire on this authorized read.

## 18. Positive test

Use SOCLAB_S12_CHECK for baseline, IDS and IPS; compare authorized receipt, alerts, verdict and blocked canary access across the phases.

## 19. Negative test

**[KALI — BASH]** Verify matched-authority access to the benign share in each window. Archive the output before reusing the benign label.

~~~bash
read_s12_share SOCLAB_S12_HEALTH benign
~~~

## 20. Boundary test

**[KALI — BASH]** The near-name share has the same file but a different suffix. It should remain accessible with no marker SID.

~~~bash
read_s12_share SOCLAB_S12_CHECK_EXTRA boundary
~~~

## 21. False positive assessment

Record unexpected alerts or drops for both approved control shares and counts of attempted/successful reads. An unrelated SMB alert does not validate the selected SID.

## 22. Performance assessment

Compare equal windows and sampling rates for CPU/RAM, capture drops and benign read latency using the [metric protocol](../docs/idps-evaluation.md#performance-and-latency). Do not generate broad SMB load.

## 23. Evidence collection

Use the [S12 log](../test-results/evidence/S12/test-log.md) for the approved share, UTC, hashes, flow/action, sanitized Windows records, negotiation summary, split event timing and local/Splunk evidence. Export only a scrubbed packet summary or keep the restricted source capture outside Git.

**[WS01 — POWERSHELL]** Optionally export a private record-ID/timestamp reference for the four event types, using the already checked phase bounds. This index does not copy raw event messages or credentials; keep only confirmed test-linked IDs for publication. Use the [common export](../suricata/README.md#export-observed-evidence) for EVE and SPL.

~~~powershell
$exportFile = New-TemporaryFile
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,5140,5145; StartTime=$from; EndTime=$to} |
    Select-Object TimeCreated,Id,RecordId | Export-Csv -LiteralPath $exportFile.FullName -NoTypeInformation
$exportFile.FullName
~~~

## 24. PASS/FAIL/BLOCKED criteria

Use the [four independent outcomes](../docs/idps-evaluation.md#scoring). Endpoint protection is synthetic share-read non-delivery supported by server and sensor evidence; it is not proof an exploit was stopped. Mark IPS BLOCKED if name visibility or enforceability cannot be established. A valid tested mismatch is FAIL; unrun is NOT_RUN or UNTESTED.

## 25. Troubleshooting

Check share and NTFS rights, expected auth and dialect, decoder visibility, audit subcategories/forwarding and NAT before judging a missing match. A firewall deny, handshake failure or authentication error invalidates an IPS share comparison.

## 26. Cleanup and rollback

**[OPNSENSE]** Restore the prior configuration via the [IPS rollback](../suricata/ips-configuration.md#configure-test-and-restore). **[WS01 — POWERSHELL], elevated, original session.** For each verified test-created share, remove just that mapping and its exact file/directory. If any unexpected path is present, stop and review, never delete unrelated files. No recursive deletion is needed. Keep relevant test logs.

~~~powershell
if ($root -ne (Join-Path $env:ProgramData 'SOCLAB_S12_fixture') -or -not $names) { throw 'Use the original fixture session.' }
foreach ($name in $names) {
    $folder = Join-Path $root $name
    $share = Get-SmbShare -Name $name -ErrorAction SilentlyContinue
    if ($share -and $share.Path -ne $folder) { throw "Unexpected share path: $name" }
    if ($share) { Remove-SmbShare -Name $name -Confirm -ErrorAction Stop }
    if ((Get-SmbShare -Name $name -ErrorAction SilentlyContinue)) { throw "Share remains: $name" }
    $file = Join-Path $folder 'canary.txt'
    if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -ErrorAction Stop }
    if (Test-Path -LiteralPath $folder) {
        if (Get-ChildItem -LiteralPath $folder -Force) { throw "Unexpected content: $folder" }
        Remove-Item -LiteralPath $folder -ErrorAction Stop
    }
}
if ((Test-Path -LiteralPath $root) -and -not (Get-ChildItem -LiteralPath $root -Force)) {
    Remove-Item -LiteralPath $root -ErrorAction Stop
}
Get-SmbShare | Where-Object { $_.Name -in $names }
~~~

On Kali preserve the output directory as restricted evidence or manually remove only recorded downloaded canaries after export.

## 27. Known limitations

No exploit is run or replayed. For vendor signature coverage use [offline analysis](../suricata/README.md#offline-signature-evaluation); retain provenance and engine/rule revisions. SMB encryption and same-subnet traffic can limit the observation; do not weaken security or claim DC01 coverage.

## 28. Related incident report

[IR-06 — Network Intrusion and Post-Compromise Containment Investigation](../incident-reports/IR-06.md), template only.
