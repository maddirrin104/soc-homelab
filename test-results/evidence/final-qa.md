# Final incident evidence QA

Reviewed 2026-12-20 UTC. **PASS** means the stated check was verified; **FAIL** means a reproducible defect remains; **BLOCKED** means the required source evidence was not accessible. A report QA PASS is an assessment of its evidence handling and conclusions, not a claim that every underlying source was available.

## Report-level matrix

| Report | Report QA | Disposition and confidence | Severity and ATT&CK check | Cleanup / follow-up |
|---|---|---|---|---|
| [IR-01](../../incident-reports/IR-01.md) | PASS | Simulated True Positive; high confidence for WS01, scheduled results only for DC01. | High production-equivalent triage: repeated incorrect-password events followed by successful administrator authentication. T1110.001 describes the simulated pattern, not how the valid credential was obtained. | PASS: two WS01 logoffs revalidated. BLOCKED: DC01 raw authentication and session follow-up. |
| [IR-02](../../incident-reports/IR-02.md) | PASS | Simulated True Positive; medium confidence at the retained-result layer. No causal link across S03 and S04. | Medium incident triage given benign marker content and no task execution proof; trigger and result severities distinguished. T1059.001/.003 describe the process activity in results; T1053.005 covers registration, not persistence. | BLOCKED: Sysmon, task source corroboration, task execution and deletion. |
| [IR-03](../../incident-reports/IR-03.md) | PASS | Simulated True Positive; high confidence based on same-host SID and source audit trail. | High production-equivalent triage for creation and local Administrators membership. T1136.001 and T1098.007 supported; not evidence of account use. | PASS: [same-SID 4733 and 4726](IR-03/security-events.md#ev-ir03-05); non-use beyond the searched WS01 scope is not established. |
| [IR-04](../../incident-reports/IR-04.md) | PASS | Simulated True Positive; medium confidence at the alert-result layer only. No single intrusion chain or exploitation inferred. | High for root password acceptance, medium probing, informational synthetic signal. T1110.001 and T1046 describe the retained patterns; [T1595.002](https://attack.mitre.org/techniques/T1595/002/) is a detection tag, not confirmed by two paths. | BLOCKED: underlying Linux/network/EVE metadata, live signature provenance, NAT/flow attribution and cleanup. |

## Outstanding evidence and regression requirements

| Requirement | Case | Status | Basis or next reproducible check |
|---|---|---|---|
| Read back original scheduled jobs/results and confirm provenance | All | PASS | 23 historical SIDs, UTC bounds and retained result counts matched the existing alert evidence. The jobs' Events endpoints did not return underlying rows. |
| Revalidate existing WS01 Security records | IR-01, IR-03 | PASS | [Three source controls](source-export-qa.md#confirmed-ws01-source-controls) reproduced 6, 17 and 4 record IDs. |
| DC01 Security 4624/4625/4634/4647, both dates | IR-01 | BLOCKED | [Dec 13](source-export-qa.md#ev-ir01-07) and [Dec 14](source-export-qa.md#ev-ir01-08) exports; exact raw DC01 host/sourcetype still unverified. |
| Sysmon Event ID 1 for encoded processes and both parent/child pairs | IR-02 | BLOCKED | [Sysmon GUID pivot](source-export-qa.md#ev-ir02-06); raw records and sourcetype unavailable. |
| DC01 Security creation, update and deletion of the scheduled task | IR-02 | BLOCKED | [Task Security channel](source-export-qa.md#ev-ir02-07); no direct registration or cleanup record visible. |
| DC01 Task Scheduler Operational execution/removal | IR-02 | BLOCKED | [Operational pivot](source-export-qa.md#ev-ir02-08); ingestion/index assignment is unverified. |
| Raw SSH authentication | IR-04 | BLOCKED | [sshd export](source-export-qa.md#ev-ir04-13) for both failure/success windows; host is known from the alert search, raw source and sourcetype are not. |
| SSH session closure and post-login behavior | IR-04 | BLOCKED | [PID-based session follow-up](source-export-qa.md#ev-ir04-17); server-side session close and post-login behavior remain unverified. |
| OPNsense filterlog events and sender metadata | IR-04 | BLOCKED | [Firewall export](source-export-qa.md#ev-ir04-14); interface-level/NAT attribution is open. |
| Suricata EVE signature row and active marker definition | IR-04 | BLOCKED | [EVE alert export](source-export-qa.md#ev-ir04-15) and an independently verified active rule definition/revision; do not infer active provenance from the name alone. |
| Suricata EVE HTTP transactions and per-event status | IR-04 | BLOCKED | [EVE HTTP export](source-export-qa.md#ev-ir04-16); aggregate 404 is not verified for every request. Separate web server access-log ingestion was not established. |
| Historical operator run labels, cross-source causality and outstanding cleanup | IR-01, IR-02, IR-04 | BLOCKED | No independent operator run log, task deletion evidence, SSH session closure or DMZ post-run verification. Existing case limitations stand. |
| Corrected repository DET-02 parity on matched WS01 input | IR-01 | PASS | Corrected and deployed each returned one identical row in both windows. The [regression evidence](detection-regression.md#post-fix-verification) preserves the old miss and verifies stricter tie and repeat handling. |
| Corrected repository DET-09 execution and synthetic parity | IR-04 | PASS | No SPL error; deployed and corrected fixtures produced identical output. See the [regression evidence](detection-regression.md#post-fix-verification). |
| Corrected repository DET-09 live replay | IR-04 | BLOCKED | Both searches completed, but Linux events are outside analyst scope. |

The ten out-of-scope searches completed with zero visible rows under the [verified role filter](README.md#search-visibility). These gaps do not invalidate the original scheduled results. The follow-up corrected the two repository SPL files only; no deployed Splunk alerts or configuration were modified.

## Automated QA and prior exit code

Run the [PowerShell QA procedure](verify-incidents.ps1) from the repository. It checks local Markdown file targets and anchors, evidence ID uniqueness and expected IDs, chronology including range ends, exact per-report detection/scenario coverage, a credential-pattern scan, and `git diff --check HEAD`. Untracked Markdown evidence is also checked for whitespace and conflict markers. Severity, confidence, claim-to-source support and cleanup were reviewed separately; those judgments are not inferred from the script.

The earlier exit code 1 was a QA harness problem: PowerShell rejected the Python-style `[:-1]` array slice, and a separate shell check passed the literal `IR-*` directory wildcard to `rg` on Windows. After those syntax/path issues, a text-only link scan also misread two SPL regexes inside fenced blocks as links. The corrected script enumerates literal paths and strips fenced blocks before link checks. The trigger-count pattern uses an ASCII Unicode escape to avoid misreading an em dash in Windows PowerShell 5.1. None of those errors indicated broken report evidence.

**Final automated result: PASS.** Four reports, 12 detections, eight scenarios, 23 original triggered entries and 39 unique evidence IDs; local links and anchors, chronology, credential scan and diff checks passed.
