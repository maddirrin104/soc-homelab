# SOC Homelab — Detection Engineering

This repository tracks 12 Splunk detections for a controlled GOAD Minilab, Ubuntu DMZ, OPNsense and Suricata lab. The [seven-day project plan](../SOC_Homelab_7_Day_Project_Plan.md) is the authoritative scope and topology specification. Its locally available filename differs from the requested “(1)” copy; no separate “(1)” file was found.

**Current state:** SPL and rule metadata have been audited and revised. All 12 rules are **UNTESTED** because no live Splunk search output or sanitized event evidence is in this repository. Ingestion and topology are described in the plan, but current index, sourcetype, field extraction, clock and routing state require verification before validation.

## Lab topology

![Supplied GOAD Minilab topology](model.png)

| Component | Plan address | Role |
|---|---|---|
| Windows 11 / VMware host | 192.168.1.47 | Hosts bridged Splunk and Kali VMs |
| Splunk VM | 192.168.1.101 | SIEM |
| Kali VM | 192.168.1.103 | Controlled test source |
| Proxmox VE | 192.168.1.202 | Hosts firewall, GOAD and DMZ |
| OPNsense WAN / LAN / OPT1 | 192.168.1.100 / 10.10.10.1/24 / 10.10.20.1/24 | Routing, firewall, Suricata |
| GOAD DC01 / WS01 | 10.10.20.2 / 10.10.20.3 | Domain controller / Windows endpoint |
| Ubuntu DMZ | 10.10.10.2 | SSH and prospective HTTP service |

Addresses come from the supplied model and plan, not current live verification. Confirm Kali → OPNsense → target routing, NAT, IDS monitoring interface and event host before attributing a logged source or target. Windows 4624/4625 may be recorded on the authenticating system; do not assume every test lands on DC01.

## Detection coverage

| ID | Rule | Primary telemetry | Scenario | Severity proposal | Status |
|---|---|---|---|---|---|
| [DET-01](rules/DET-01.md) | Multiple Failed Windows Logons | Security 4625 | S01 | medium | UNTESTED |
| [DET-02](rules/DET-02.md) | Successful Windows Logon After Failures | Security 4624/4625 | S02 | high | UNTESTED |
| [DET-03](rules/DET-03.md) | PowerShell Encoded Command Execution | Sysmon 1 | S03 | high | UNTESTED |
| [DET-04](rules/DET-04.md) | PowerShell Spawning Command Shell | Sysmon 1 | S03 | medium | UNTESTED |
| [DET-05](rules/DET-05.md) | Suspicious Scheduled Task Creation | Security 4698 | S04 | medium/high by action | UNTESTED |
| [DET-06](rules/DET-06.md) | New Local User Account Created | Security 4720 | S05 | medium | UNTESTED |
| [DET-07](rules/DET-07.md) | User Added to Local Administrators | Security 4732 | S05 | high | UNTESTED |
| [DET-08](rules/DET-08.md) | Multiple Failed SSH Logins | Ubuntu sshd | S06 | medium | UNTESTED |
| [DET-09](rules/DET-09.md) | Successful SSH Login After Failures | Ubuntu sshd | S06 | high password / medium public key | UNTESTED |
| [DET-10](rules/DET-10.md) | Potential Multi-Port Scan | OPNsense filterlog | S07 | medium | UNTESTED |
| [DET-11](rules/DET-11.md) | Suricata HTTP Probe IDS Alert | EVE alert | S08 | informational synthetic check | UNTESTED |
| [DET-12](rules/DET-12.md) | Suspicious HTTP Path Probing | EVE http | S08 | medium | UNTESTED |

Scenario labels S01–S08 follow the plan. The empty ATK-01–ATK-08 files in scenarios/ are placeholders and do not document completed simulations. Report scope follows the plan: IR-01 S01–S02, IR-02 S03–S04, IR-03 S05, IR-04 S06–S08. None of the empty incident report files is evidence of an investigation.

## Audit and validation records

- [Detection matrix](docs/detection-matrix.md): rule paths, telemetry, windows and ATT&CK context.
- [Telemetry inventory](docs/telemetry-inventory.md) and [field mapping](docs/field-mapping.md): what must be confirmed in Splunk.
- [Validation matrix](docs/validation-results.md): truthful statuses and required tests.
- [Limitations](docs/limitations.md) and [audit findings](docs/detection-audit.md): dependencies and residual risk.
- Individual rules/DET-XX.md pages: positive, negative, boundary and triage instructions.

Saved searches and suppression settings in rule metadata are **proposals**, not deployed configuration. The empty splunk/savedsearches.conf does not establish alert execution. A PASS requires the raw event, search result, test window and sanitized evidence. No attack simulation, commit, push or live Splunk validation was performed by this audit.

## Next workflow

1. Confirm current data sources, extracted fields, event host, timestamps and firewall/IDS packet path using the telemetry inventory.
2. Run each SPL against a bounded historical window, verify returned fields and record parser corrections.
3. Execute the plan’s controlled S01–S08 scenarios only when ready, including negative and edge cases; preserve sanitized evidence and cleanup records.
4. Update the validation matrix from UNTESTED only when evidence supports the result, then proceed to investigation and dashboard work.

Do not publish credentials, raw sensitive logs, private configurations or unsupported compromise claims.
