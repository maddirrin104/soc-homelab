# IDS/IPS experimental evaluation

Status: planned, not executed. Use the [scenario index](../scenarios/README.md#advanced-idsips-sequence) and separate [outcome](../test-results/idps-validation-matrix.csv) and [performance](../test-results/idps-performance.csv) records. Live positives are synthetic controls. Offline classification is optional and must remain a distinct scope.

## Test controls and phases

| Phase | Selected rule | Main observation |
|---|---|---|
| A — Baseline | Existing approved state; no selected Drop in the fixture path | Prove delivery/receipt and benign baseline before judging prevention. Do not disable unrelated existing controls. |
| B — Passive IDS | Confirmed capture path; selected SID Alert | Show that the exact marker matches and still reaches the endpoint. Verify local EVE versus forwarded evidence. |
| C — Inline IPS | Supported enforcement path; same SID/rev set to Drop | Repeat the same input. Validate enforcement and non-delivery independently, and prove normal traffic remains available. |

Use the same source, destination, route/NAT stage, target service, request/share names, input bytes and request count/spacing, application state and firewall allow/deny policy. Record any scoped inline hook, initial app state, capture driver/offloads and unavoidable differences; if other changes can explain an outcome, restart baseline or label the comparison inconclusive. Use fresh connections and separate UTC windows for positive, benign and boundary cases, stabilize measurement intervals and verify log receipt in each. Never use a production adjustment to make the comparison pass.

## Scoring

| Outcome | PASS requires | Insufficient evidence |
|---|---|---|
| IDS detection | Verified passive mode, same scoped input, known loaded SID/rev, actual EVE match tied to the run and independent delivery evidence | Rule enabled, generic alert, static draft or offline match alone |
| IPS enforcement | Verified inline path and effective Drop, matching attempt seen upstream, independent enforcement evidence (local verdict/counters and pre/post capture or equivalent) excluding upstream failure or unrelated rule | EVE blocked alone, timeout, TLS failure, missing data or firewall deny |
| Endpoint protection | Known baseline/IDS canary delivery, same eligible inline attempt, no completed marker receipt and functional endpoint logging/controls; restrict claim to the synthetic canary | Merely absent log, unchanged process inventory, no response, or no downstream evidence |
| Benign traffic | Matched negative and boundary cases still complete with expected result and no unintended blocking, under the same mode/route | No alert only, without positive proof of benign transaction |
| Offline signature coverage | Provenance, fixture and ruleset hashes/version, intended SID/rev, match/no-match for each eligible archive case | Effective prevention, general exploit coverage or evidence of endpoint execution |

FAIL means an eligible, completed test contradicted the predefined expectation; BLOCKED means a verified missing condition prevents a test or defensible classification. Record a reason and affected phase. UNTESTED/NOT_RUN means no run; missing values remain blank, not zero. If scoring an optional archived capture, add a separate offline row or note linked to provenance and leave live claims unchanged. Keep observations and conclusions separate. A disagreement between capture and endpoint receipts needs explanation before scoring.

## Performance and latency

1. Before each phase record mode, interface, load and instrumentation (sensor engine/VM versus hypervisor), comparable control/positive attempt counts, sampling source, window and cadence. Sample CPU as percent and RAM in MiB from the same tools, such as Proxmox VM metrics and existing OPNsense/Suricata statistics. State whether CPU is normalized by vCPU and how RAM is defined; retain raw screenshots/exports as evidence without importing templates as telemetry.
2. Record observed capture cumulative received/dropped counters appropriate to that driver at window start/end. Calculate deltas only without restart/reset/wrap. If counters are unsupported, record unknown with reason. Report inspection capture drops separately from intentional policy Drop and interface/driver drops. Do not invent a common counter name across versions.
3. Measure the identical benign transaction with the same source, endpoint and client settings (HTTP total seconds or timed benign SMB transfer), recording sample count, duration and errors. Keep raw measurements and unit; compare within one protocol and similar load. Document the stop/rollback threshold before the run.
4. If clocks are synchronized and request/alert association is exact, report detection latency as sensor alert timestamp minus the observed UTC request timestamp (prefer upstream capture), record both values and uncertainty. Splunk _indextime minus _time is an ingestion-delay estimate, **not** detection latency. A negative/time-ambiguous value is diagnostic, not a valid latency.
5. Record accepted canary bytes from the validated client hash for inbound reads or receiver hash/byte records for outbound POST, not flow bytes or curl's outbound counter. A measured zero requires evidence, not a missing log.
6. Count unexpected benign alert/drop events per scoped SID alongside the number of attempted valid controls. Report repeats by alert events and flow/transaction where visible. Do not compute accuracy, precision, recall or a generalized false-positive rate without a labeled corpus and denominators.

Use [limitations](idps-limitations.md) when summarizing results. Templates contain no data.
