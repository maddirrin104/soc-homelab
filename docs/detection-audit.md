# Detection engineering audit — 12 rules

Source of truth: [seven-day plan](../../SOC_Homelab_7_Day_Project_Plan.md), especially sections 2 and 4. The requested filename with “(1)” was not present; the adjacent unsuffixed Markdown plan and supplied model.png describe the same GOAD Minilab. Repository review covered README, all 12 SPL files, all 12 rule pages, empty docs/scenario/report files, savedsearches.conf and topology image. No live Splunk search, attack simulation or alert deployment occurred.

## Findings and remediation

| Finding | Severity | Affected rules | Remediation | Remaining dependency |
|---|---|---|---|---|
| README mapped DET-03–09 and topology to an obsolete three-day plan; rule pages all duplicated DET-01 | High | repository | Rewrote README and individual metadata; corrected DC01/WS01 addresses and report/scenario mapping | Confirm live addresses and routes |
| Fixed five-minute authentication bins split bursts, and identity fields could conflate account/domain or case | High | 01, 08 | Rolling threshold crossing; Windows domain/user normalization and exact-case Linux user | Verify extraction and threshold on events |
| Authentication success correlation could include equal-time events or repeat alerts; method semantics were obscured | High | 02, 09 | Ordered events, first success in window, method-specific output, proposed search lag/throttle | Verify _time and late-arrival behavior; deploy suppression |
| Broad encoded-command regex missed valid abbreviations and matched flags loosely | Medium | 03 | Require PowerShell image, recognized encoded flag and Base64-like argument | Verify local executable versions and command lines |
| ParentImage alone implied verified process lineage | High | 04 | Require observed PowerShell ProcessGuid to match child ParentProcessGuid | Both Sysmon events and sufficient lookback |
| All scheduled tasks received review priority | Medium | 05 | Emit only selected suspicious actions, classify encoded PowerShell and selected interpreter actions | Verify 4698 TaskContent XML and establish baseline |
| New account local scope depended on host assumption; actor and target could be confused | High | 06, 07 | Host/domain heuristic documented, actor/target separated, group SID retained; DET-07 moved to windows/ | Confirm WS01/DC01 roles and event fields |
| Wildcard index searches and lowercasing reduced SSH precision | Medium | 08, 09 | Removed explicit index=* and preserved username case | Discover actual Linux index/sourcetype/source, then narrow |
| Unanchored firewall regex could read wrong CSV fields as ports, regardless of protocol/action/interface | High | 10 | Removed positional regex; require parsed TCP tuple, action and interface | Inspect raw filterlog and parser; correct field aliases before use |
| Candidate Suricata SID looked like real web-threat evidence | High | 11 | Explicit informational synthetic IDS pipeline check; no ATT&CK claim | Verify SID 1000001, rule provenance, EVE parser and monitored interface |
| HTTP probe rule discarded web investigation context and weakly normalized URI | Medium | 12 | Normalize path and include method, status, host header, user agent and destination ports | Verify EVE http fields, web access logs and TLS visibility |
| No evidence-backed validation, inventory or alert schedule existed | High | all | Added inventory, mapping, matrix, limitations and schedule proposals | Run live positive, negative and edge tests and preserve sanitized evidence |

## Output and alerting review

The supported common fields are detection_id, detection_name, severity, _time, event_count, first_seen and last_seen. src_ip, dest_ip, dest_host, user and actor appear only when supported by the telemetry. MITRE fields are absent on DET-11 because a synthetic test SID alone has no defensible technique mapping. For DET-03–07, event_count=1 except DET-04's two linked process events. DET-10's event_count is logged packets, not attempts or completed connections.

DET-01/08 threshold crossing reduces duplicates within a run; overlapping saved-search runs can still rediscover the same event. DET-02/09 report the first success in a correlation window; later independent sessions may be suppressed. The [schedule table](detection-matrix.md) proposes time lag and per-key throttles. Splunk saved searches, search bounds, alert conditions and throttles have not been deployed or tested. Fixed 5-minute buckets in DET-10/12 can split behavior at boundaries; run explicit boundary tests before promotion.

## Queries requiring live Splunk verification

1. Confirm current Windows index/source variants and extracted EventCode, TargetUserName, TargetDomainName, IpAddress, LogonType, Computer, SubjectUserName, MemberSid, TargetSid, TaskContent and Sysmon GUID/command-line fields.
2. Confirm paired 4625→4624 and failed→accepted sshd events preserve correlation keys and event ordering. Compare _time, raw timestamp and _indextime.
3. Discover Linux SSH index/sourcetype/source and narrow DET-08/09 search prefixes.
4. Discover OPNsense index/sourcetype/source, inspect raw filterlog CSV against extracted src/dest IP, destination port, TCP protocol, action and interface. DET-10 needs this before interpreting any hit.
5. Confirm Suricata EVE index, event_type and nested field extraction; inspect signature rule for SID 1000001 and test HTTP versus alert events. Validate URI normalization and optional web access corroboration.
6. Run each SPL in a bounded historical time range, inspect job warnings and field population, then perform the positive, benign and boundary tests in [validation matrix](validation-results.md).

## Unresolved dependencies and status

All 12 rules are **UNTESTED**. The plan describes previously received telemetry, but this audit has no current sample proving missing prerequisites; no rule is marked BLOCKED. Prioritize feed/field verification and clock/routing checks before S01–S08. Do not infer a real intrusion or a PASS from SPL syntax, empty placeholder files or the synthetic Suricata marker.

## Reference notes

- [Microsoft PowerShell command-line options](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_pwsh) document -EncodedCommand, -e and -ec for pwsh. [Microsoft Windows PowerShell options](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe) document -EncodedCommand. The -enc abbreviation is included as a candidate seen in existing detection practice and requires local execution validation.
- [Splunk streamstats reference](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/9.3/search-commands/streamstats) requires time ordering for time_window.
- [MITRE T1098.007](https://attack.mitre.org/techniques/T1098/007/) covers adding users to local/domain groups. [MITRE T1595.002](https://attack.mitre.org/techniques/T1595/002/) describes vulnerability scanning context, not proof of compromise.
