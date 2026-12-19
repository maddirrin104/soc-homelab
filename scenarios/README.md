# SOC Homelab simulation playbooks

These are manual validation procedures for the current repository SPL, not a record of completed simulations. All 12 rules remain **UNTESTED**. See [simulation readiness](../docs/simulation-readiness.md) for the required live checks and known discrepancies.

## Execution order and coverage

Complete the global pre-flight first. Run S01 through S08 in order. If a prerequisite blocks one scenario, document it and continue with independent scenarios. Use separate windows (or clearly isolated, dedicated test keys) for positive, negative and boundary cases. In particular, S02 can also trigger DET-01; do not reuse the S01 attempts as the S02 baseline. Run S07 after S06 so SSH traffic does not contribute ports to the same firewall bucket, and keep the S08 tests in their own buckets.

| Order | Scenario | Detection coverage | Future incident report |
|---|---|---|---|
| 1 | [S01 — Multiple Failed Windows Logons](ATK-01.md) | [DET-01](../detections/windows/DET-01.spl) | [IR-01](../incident-reports/IR-01.md) |
| 2 | [S02 — Successful Windows Logon After Failures](ATK-02.md) | [DET-02](../detections/windows/DET-02.spl) | [IR-01](../incident-reports/IR-01.md) |
| 3 | [S03 — Encoded PowerShell and Command Shell Execution](ATK-03.md) | [DET-03](../detections/windows/DET-03.spl), [DET-04](../detections/windows/DET-04.spl) | [IR-02](../incident-reports/IR-02.md) |
| 4 | [S04 — Suspicious Scheduled Task Creation](ATK-04.md) | [DET-05](../detections/windows/DET-05.spl) | [IR-02](../incident-reports/IR-02.md) |
| 5 | [S05 — Local Account Creation and Privileged Group Modification](ATK-05.md) | [DET-06](../detections/windows/DET-06.spl), [DET-07](../detections/windows/DET-07.spl) | [IR-03](../incident-reports/IR-03.md) |
| 6 | [S06 — SSH Failed Logins Followed by Success](ATK-06.md) | [DET-08](../detections/linux/DET-08.spl), [DET-09](../detections/linux/DET-09.spl) | [IR-04](../incident-reports/IR-04.md) |
| 7 | [S07 — Controlled TCP Port Discovery](ATK-07.md) | [DET-10](../detections/network/DET-10.spl) | [IR-04](../incident-reports/IR-04.md) |
| 8 | [S08 — HTTP Path Probing and Suricata IDS Validation](ATK-08.md) | [DET-11](../detections/network/DET-11.spl), [DET-12](../detections/network/DET-12.spl) | [IR-04](../incident-reports/IR-04.md) |

The incident links are placeholders. Write investigations only after collecting actual evidence.

## Advanced IDS/IPS sequence

After the global checks and, if available, the S08 EVE smoke test, run the following in order. These are manual, unexecuted validation procedures. Live cases use benign canaries; existing authorized capture analysis stays offline and can only measure signature coverage. The advanced searches do not add scheduled alerts or change the original detection mapping.

| Order | Scenario | Live control | Future incident report |
|---|---|---|---|
| 9 | [S09 — SQL injection context](ATK-09.md) | Static HTTP record delivery | [IR-05](../incident-reports/IR-05.md) |
| 10 | [S10 — Directory traversal context](ATK-10.md) | Static HTTP file delivery | [IR-05](../incident-reports/IR-05.md) |
| 11 | [S11 — RCE and command injection context](ATK-11.md) | Static request receipt, no execution | [IR-05](../incident-reports/IR-05.md) |
| 12 | [S12 — SMB intrusion context](ATK-12.md) | Authorized SMB share access | [IR-06](../incident-reports/IR-06.md) |
| 13 | [S13 — C2 and exfiltration context](ATK-13.md) | Synthetic outbound HTTP transfer | [IR-06](../incident-reports/IR-06.md) |

Use the [IDS/IPS guide](../suricata/README.md), [readiness gates](../docs/idps-readiness.md) and [evaluation method](../docs/idps-evaluation.md). Keep baseline, passive IDS and inline IPS windows separate; score detection, enforcement, canary protection and benign continuity independently. Use the [advanced evidence templates](../test-results/evidence/) and [status matrix](../test-results/idps-validation-matrix.csv), not the S01–S08 scheduling checklist.

## Global prerequisites

- Verify the [topology](../model.png) and [paths to each sensor](../docs/simulation-readiness.md#network-paths). Prefer Kali for network-origin tests. Use a legitimate WS01 console/session when the event requires a local Windows action. Do not assume the presence of SMB, RDP, WinRM, SSH or a web service.
- Confirm lab-only accounts and resources, current audit policies, lockout and ban limits, and access to Splunk Search, saved-search jobs and Triggered Alerts. Use password prompts; never paste passwords into commands or evidence.
- Confirm the actual index, source, sourcetype, host, required fields and latest event for each family using the [telemetry inventory](../docs/telemetry-inventory.md) and the scenario's field query. Record discrepancies; a discovery query matching another index does not make the production SPL pass.
- Compare endpoint, firewall, IDS and Splunk clocks. Record UTC as well as the operator time zone and measure ingestion delay using raw timestamp, _time and _indextime.
- Record the exact saved alert title, app, owner, search text/revision, earliest/latest, cron schedule and time zone, result condition, trigger mode, actions, tracking and throttles. The scenario presets are **proposals**, not proof of the deployed settings. Inspect only; do not edit or manually run alerts for scheduler evidence.

## Scheduled alert verification

Perform this separately from the manual Search & Reporting run. Manually running a search (including **Run** on a saved search) does not prove that Splunk scheduled or triggered the alert.

1. Before testing, check **Settings > Searches, reports, and alerts** for the deployed alert's settings. Choose test timing so its trigger event or full bucket falls in a scheduled job's actual search bounds; account for lag and any active throttle. Monitor the next eligible scheduled run(s).
2. For that rule, use the search below in **Splunk at 192.168.1.101 / Splunk Search (SPL)**. Set the picker around the expected scheduler execution and replace the placeholder with the exact saved-search name. Expect the run's status, time, saved-search name and SID when exposed; fields differ by version. Add an app/owner filter only after confirming the corresponding fields.

~~~spl
index=_internal sourcetype=scheduler savedsearch_name="<EXACT_SAVED_ALERT_NAME>"
| sort 0 -_time
| table _time host app user savedsearch_name status reason scheduled_time dispatch_time sid result_count alert_actions _raw
~~~

3. Use the scheduled SID in **Activity > Jobs** or the alert's job history. Open the job results and Job Inspector, confirm the actual bounds/search and match the scenario tuple, expected row count and output. A scheduler status of success is dispatch/execution evidence, not proof of a trigger. If internal logs are unavailable, use job history where permitted and note the visibility gap.
4. In **Activity > Triggered Alerts**, find the same title and occurrence (match the SID where exposed). Capture its timestamp and severity and correlate it to the scheduled job. If tracking is disabled, use an existing configured action's execution record tied to that SID. A result row alone or a configured action name alone is not trigger evidence. An unavailable trigger record is a verification gap; do not enable tracking or change actions for this task.
5. If Search matches but alert evidence is missing, compare the saved SPL with the repo, the owner/app context and permissions, picker versus job bounds, late indexing, job status (skipped/failed jobs and reasons), actual condition/trigger mode, throttles, tracking and action execution. If the scheduled job had no results, debug telemetry, extraction and time range before troubleshooting the action.

## Evidence collection and validation checklist

1. Create the evidence folder for the scenario under [test-results](../test-results/) only when you run it: test-results/evidence/S01 through test-results/evidence/S08. Keep each repeat run separately named under its scenario folder if needed.
2. Use **test-log.md** to record case and run ID, start/end in UTC plus local time zone, actual source IP and target host/IP, test account or actor, event and index times, search bounds with time zone, actual index/source/sourcetype, repository SPL revision (commit hash and whether clean), saved-alert title/revision, SID, expected/observed results and counts, and rollback checks.
3. Export **raw-event.json** with the sanitized real events and their identifiers; **detection-result.csv** with the manual positive SPL rows; and **triggered-alert.png** with the genuine scheduled occurrence (or record why tracking was unavailable and preserve available action evidence). Save **positive-test.csv**, **negative-test.csv** and **boundary-test.csv** with actual per-rule case outcomes, count, search window and evidence reference. For an empty detection result, record zero in the case CSV and preserve the raw control event and search/job context. Do not manufacture a screenshot or export.
4. Compare endpoint events, raw Splunk data, normalized fields and unmodified detection results. Run the three cases with the specified controls. Record manual-match, scheduled-trigger and cleanup outcomes separately. A missing control event is not a valid negative result.
5. Update the [CSV validation matrix](../test-results/validation-matrix.csv) and [validation record](../docs/validation-results.md) only after review. **PASS** needs real raw evidence, expected manual results for all required cases, scheduled trigger evidence for the positive, and cleanup confirmation. **FAIL** means a completed test with established prerequisites did not meet the expectations; note the failing layer. **BLOCKED** means a prerequisite or evidence capability needed for the case was verified unavailable. Leave unrun cases **UNTESTED**. Never infer exploitation from a lab match.

## Safety and cleanup

Stay on the listed lab assets and use only the test accounts, tasks, markers, ports and paths assigned to the run. Avoid password lists, repeated retries, remote execution, exploitation and subnet scans. Stop on a lockout warning, unexpected target, missing logging or unplanned state change. Remove only artifacts created for this run, confirm rollback, keep audit evidence, and redact credentials and unrelated sensitive data before publishing.
