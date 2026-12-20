# DET-02 and DET-09 SPL regression evidence

The original review re-read deployed saved searches in the `search` app and ran the then-current repository SPL unmodified. The deployed snapshots are in [IR-01 queries](IR-01/queries.md#deployed-spl-that-differs-from-the-working-tree) and [IR-04 queries](IR-04/queries.md#deployed-spl-that-differs-from-the-working-tree). Both alerts run every minute, with relative bounds `-12m@m` to `-1m@m`. Job bounds, job counts and retained results for all 23 original scheduled alert SIDs matched the stored notes on read-back. The original jobs' Events endpoints returned no rows under this role; the retained Results endpoints returned the documented rows. The first sections preserve the pre-fix comparison; see [post-fix verification](#post-fix-verification) for current repository results.

## DET-02 semantic diff

| Step | Deployed | Pre-fix repository | Potential or observed effect |
|---|---|---|---|
| Input and extraction | XML Security only; filters logon types 3/10 in base search. Uses `TargetUserName`, `TargetDomainName`, `IpAddress`, `Computer` and `LogonType`. | Adds classic Security source, fallbacks for account/domain/address/host/logon type, and explicit validation of account, source address and destination host. Rejects `unknown` source; string-normalizes logon type. | Repository can accept more source/field variants but exclude some normally grouped rows with malformed or placeholder values; this edge was not measured in source data. |
| Domain key | Lowercases domain and maps `minilab` to `mini.lab` **before** building `user`. | Builds `user` from lowercased raw domain and account (account only for null/blank/dash domain). Copies, trims and maps `account_domain` **after** correlation, without rebuilding `user`; neither domain field is projected. | Separates the observed `mini.lab` failure records from the `MINILAB` success records. Both restricted WS01 windows demonstrate the loss of the match. |
| Ordering | Sorts by `_time`, then `EventRecordID`. | Sorts by `_time`, then `is_failure`, placing a success before failures at equal timestamp. Also requires `first_seen<event_time`. | For tied event times, the deployed variant can count failures with earlier record IDs on the same host; the repository version excludes same-time failures. The synthetic tie case demonstrates the difference, not real event order outside that fixture. |
| Rolling count | Ten minutes; `count(eval(EventCode=4625))`; emits any 4624 at or above the failure threshold. | Ten minutes; sums failure/success indicators and requires `successes_in_window=1`. The current success is counted. | Additional 4624s may produce deployed matches while eligible failures remain; repository suppresses later successes in the same rolling window, even if the earlier success was not a qualifying alert. This is query behavior, not proof of scheduler throttling settings. |

Result columns, configured ten-minute threshold structure and fixed high result severity are otherwise equivalent on supported input.

## DET-09 semantic diff

| Step | Deployed | Pre-fix repository | Potential or observed effect |
|---|---|---|---|
| Rolling count | `streamstats time_window=10m current=t`; `successes_before=1` includes the current success despite the field name. | `streamstats time_window=10m current=f`; `coalesce(successes_before,0)=0` excludes the current event in theory. | Both predicates intend to reject an earlier success within the rolling window. They are not operationally equivalent here: this Splunk build rejects `current=f` combined with `time_window` and aborts the job. |
| Other logic | Same parsed SSH messages, sort and grouping, three-failure threshold, `first_seen<event_time`, method-dependent result severity and output fields. | Same. | A deployed password row is high and a public-key row is medium **at the result layer**; it does not follow that each configured trigger uses the same severity. |

## Manual production-data replays

These are **manual detection reruns** under the restricted role, not original triggers and not source event exports. The two WS01 successful rows exactly matched the corresponding original result tuple, timestamps and failure counts. For SSH, the deployed search completing with zero eligible events under the filter is not a regression pass for live SSH data.

| Pair | Original UTC job bounds | Deployed manual SID and result | Pre-fix repository manual SID and result |
|---|---|---|---|
| DET-02 A | 2026-12-13T15:58:00Z to 2026-12-13T16:09:00Z | `1797759895.1097`: 1 row(s) (4 failures before WS01 success) | `1797759895.1100`: 0 rows |
| DET-02 B | 2026-12-14T14:52:00Z to 2026-12-14T15:03:00Z | `1797759895.1102`: 1 row(s) (15 failures before WS01 success) | `1797759895.1105`: 0 rows |
| DET-09 C | 2026-12-20T05:51:00Z to 2026-12-20T06:02:00Z | `1797759895.1099`: 0 row(s); SSH out of scope | `1797759895.1103`: SPL error (no valid result count) |
| DET-09 D | 2026-12-20T06:02:00Z to 2026-12-20T06:13:00Z | `1797759895.1106`: 0 row(s); SSH out of scope | `1797759895.1108`: SPL error (no valid result count) |

## Synthetic SPL-only regression

Fixtures use `makeresults` and synthetic rows only; no endpoints, logs or saved search definitions were modified. Each harness replaces the input fetch (and, for SSH, raw message extraction), then executes the rest of the corresponding variant unchanged. These runs test correlation semantics, not log ingestion, parsing, saved search scheduling or historical operator behavior.

| Fixture | Deployed | Pre-fix repository |
|---|---|---|
| DET-02: mixed alias, repeated successes, and failures/request tied at one timestamp | `1797759895.1098`: 4 rows — alias, both repeat successes, and tie. | `1797759895.1104`: 1 row — first repeat success only. |
| DET-09: password, public key, repeat success, tie, and expired failures | `1797759895.1101`: 2 rows — first password (high) and public-key (medium) successes; neither tie nor expired group matched. | `1797759895.1107`: job failed: `Cannot set current to false when using a time window.` |

### Reproduction

Use each fixture prefix below in Search & Reporting. For DET-02 append the deployed SPL beginning at `| eval domain=` or the repository SPL beginning at `| eval account=`. For DET-09 append the corresponding SPL beginning at `| where isnotnull(auth_result)`. The replays of original event windows above use the whole corresponding search.

#### DET-02 fixture prefix

```spl
| makeresults
| eval fixture=split("alias,1,4625,mini.lab,101;alias,2,4625,mini.lab,102;alias,3,4625,mini.lab,103;alias,4,4624,MINILAB,104;repeat,1,4625,mini.lab,201;repeat,2,4625,mini.lab,202;repeat,3,4625,mini.lab,203;repeat,4,4624,mini.lab,204;repeat,5,4624,mini.lab,205;tie,4,4625,mini.lab,301;tie,4,4625,mini.lab,302;tie,4,4625,mini.lab,303;tie,4,4624,mini.lab,304",";")
| mvexpand fixture
| eval cols=split(fixture,","), _time=1700000000+tonumber(mvindex(cols,1))
| eval TargetUserName=mvindex(cols,0), EventCode=tonumber(mvindex(cols,2)), TargetDomainName=mvindex(cols,3), EventRecordID=tonumber(mvindex(cols,4)), IpAddress="192.0.2.10", Computer="fixture", LogonType=3
```

#### DET-09 fixture prefix

```spl
| makeresults
| eval fixture=split("password,1,Failed,password;password,2,Failed,password;password,3,Failed,password;password,4,Accepted,password;password,5,Accepted,password;publickey,1,Failed,password;publickey,2,Failed,password;publickey,3,Failed,password;publickey,4,Accepted,publickey;tie,4,Failed,password;tie,4,Failed,password;tie,4,Failed,password;tie,4,Accepted,password;expired,1,Failed,password;expired,2,Failed,password;expired,3,Failed,password;expired,604,Accepted,password",";")
| mvexpand fixture
| eval cols=split(fixture,","), _time=1700000000+tonumber(mvindex(cols,1))
| eval account=mvindex(cols,0), auth_result=mvindex(cols,2), auth_method=mvindex(cols,3), src_ip="192.0.2.10", host="fixture"
```

Pre-fix disposition: **FAIL** for the former repository DET-02 on the tested WS01 data and for former repository DET-09 execution on this Splunk build; **BLOCKED** for a production-data replay of deployed DET-09. No detection change was applied during the original review.

## Post-fix verification

On 2026-12-20 UTC, only the repository DET-02 and DET-09 SPL were changed. The deployed definitions were re-read and tested as **read-only manual searches**; no saved search, scheduler, or source events were changed. The pre-fix sections above retain the original failure evidence and SIDs. The [Splunk streamstats reference](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/9.4/search-commands/streamstats) documents time sorting and the inclusion of the current row with `current=true`; the boundary behavior below comes from the actual jobs on this build.

| Rule | Pre-fix failure | Correction and comparison with deployed |
|---|---|---|
| [DET-02](../../detections/windows/DET-02.spl) | Baseline false negative on mixed domain forms; previously trimmed/mapped only after producing the correlation key. | Trim/lowercase the domain and map `minilab` to `mini.lab` before forming the user key. Retain the repository's classic and XML source predicates, fallbacks, grouping by normalized user/source/host/logon type, minimum three failures, and first-success-only policy. Unlike deployed, same-time failures cannot qualify and repeated successes within one rolling window are suppressed. |
| [DET-09](../../detections/linux/DET-09.spl) | Baseline SPL failed because this Splunk build rejects `time_window` with `current=f`. | Use `current=t` with `successes_in_window=1`. On a success row, the current row adds one success and zero failures; a second processed success in the window is rejected. This matches deployed correlation behavior, names the inclusive counter accurately, and preserves the exact-case user/source/host grouping and password versus public-key output. |

Repository Git blob IDs (before → tested working tree): DET-02 `7f402d4df2b64e05b717fa2b9d2a19ac226d705f` → `b3f0e2f940e243edec567a7ad753588e437b3261`; DET-09 `a3dc979c3a1d6520d24dcb27d0bec68e948be969` → `66527e59e407f9dc58c9beb98d4a75a8e991e7da`.

### Post-fix historical replays

These are manual results, **not** new alerts. Bounds are UTC: earliest inclusive and latest exclusive. The [scope filter](README.md#search-visibility) still permits only WS01 Security events.

| Rule / bounds (UTC) | Corrected SID and outcome | Deployed SID and outcome | Status |
|---|---|---|---|
| DET-02 2026-12-13T15:58:00Z to 2026-12-13T16:09:00Z | `1797763239.2294`: 1 WS01 row at 2026-12-13T16:08:16.913Z, 4 failures before success | `1797763239.2301`: 1 identical output row | PASS — WS01 |
| DET-02 2026-12-14T14:52:00Z to 2026-12-14T15:03:00Z | `1797763239.2304`: 1 WS01 row at 2026-12-14T15:02:15.799Z, 15 failures before success | `1797763239.2307`: 1 identical output row | PASS — WS01 |
| DET-09 2026-12-20T05:51:00Z to 2026-12-20T06:02:00Z | `1797763239.2295`: completed with zero visible SSH events | `1797763239.2302`: completed with zero visible SSH events | BLOCKED — live SSH telemetry |
| DET-09 2026-12-20T06:02:00Z to 2026-12-20T06:13:00Z | `1797763239.2306`: completed with zero visible SSH events | `1797763239.2309`: completed with zero visible SSH events | BLOCKED — live SSH telemetry |

The historical WS01 rows matched field-for-field against deployed and are corroborated by [December 13 Security records](IR-01/security-events.md#ev-ir01-05) and [December 14 Security records](IR-01/security-events.md#ev-ir01-06). DC01 is still out of scope. For DET-09, a completed zero-row result proves syntax compatibility in these windows, not actual SSH detection coverage. Use the [SSH source export](source-export-qa.md#ev-ir04-13) or an authorized account with Linux search scope for live corroboration.

### Post-fix synthetic results

The original fixture inputs above were rerun unchanged. The expanded inputs below were also dispatched as ad hoc SPL searches; they do not create source events or run attack simulations. The expanded SSH fixture passes synthetic message text through the detection's actual `rex`; it does not test indexing or parsing differences in genuine sshd telemetry. The expanded Windows fixture populates Security fields and tests the downstream correlation, not XML extraction. The assertions compared success times, tuple values, failure and event counts, first and last seen, and SSH authentication method, correlation type and severity.

| Rule | Original fixture rerun: corrected / deployed | Expanded fixture: corrected / deployed |
|---|---|---|
| DET-02 | `1797763239.2296`: 2 rows / `1797763239.2305`: 4 rows | `1797763239.2303`: 8 rows / `1797763239.2308`: 11 rows; 20 corrected cases passed |
| DET-09 | `1797763239.2297`: 2 rows / `1797763239.2299`: 2 rows | `1797763239.2298`: 8 rows / `1797763239.2300`: 8 rows; 20 corrected cases passed |

Both versions of both rules included a failure 599 seconds before the success and excluded it at 600 and 601 seconds on this build. When pairs of failures and successes have identical timestamps, the repository searches put successes first. DET-02 deployed also emitted in the all-tied and partial-tie cases and for subsequent successes; the corrected version did not. DET-09 returned identical rows for the expanded fixture in deployed and corrected variants: high for password, medium for public key, and no second success even when the method changed. Scheduler deduplication across overlapping jobs was not tested or changed.

| Expanded case | DET-02 corrected / deployed (rows) | DET-09 corrected / deployed (rows) |
|---|---|---|
| `baseline` | 1 / 1 | 1 / 1 |
| `isolated_success` | 0 / 0 | 0 / 0 |
| `insufficient_failures` | 0 / 0 | 0 / 0 |
| `failures_after_success` | 0 / 0 | 0 / 0 |
| `different_user` | 0 / 0 | 0 / 0 |
| `different_source` | 0 / 0 | 0 / 0 |
| `different_host` | 0 / 0 | 0 / 0 |
| `repeat_success` | 1 / 2 | 1 / 1 |
| `all_tied` | 0 / 1 | 0 / 0 |
| `partial_tie` | 0 / 1 | 0 / 0 |
| `within_599s` | 1 / 1 | 1 / 1 |
| `exactly_600s` | 0 / 0 | 0 / 0 |
| `outside_601s` | 0 / 0 | 0 / 0 |
| `prior_success_blocks` | 0 / 1 | 0 / 0 |
| `new_window_rearms` | 2 / 2 | 2 / 2 |
| `domain_alias` | 1 / 1 | — |
| `padded_domain_alias` | 1 / 0 | — |
| `different_domain` | 0 / 0 | — |
| `different_logon_type` | 0 / 0 | — |
| `missing_domain` | 1 / 1 | — |
| `public_key` | — | 1 / 1 |
| `password_then_publickey` | — | 1 / 1 |
| `publickey_then_password` | — | 1 / 1 |
| `username_case` | — | 0 / 0 |
| `failed_publickey_not_counted` | — | 0 / 0 |

### Expanded fixture reproduction

For DET-02 append the repository SPL beginning at `| eval account=`, or the deployed snapshot beginning at `| eval domain=`. For DET-09 append either variant from its `| rex field=_raw` line. Use the full detection with the absolute bounds above to reproduce the historical jobs. Each fixture keeps test groups more than ten minutes apart.

#### DET-02 expanded input

```spl
| makeresults
| eval fixture=mvappend(
    "1,4625,baseline,192.0.2.10,fixture-node,mini.lab,3,1",
    "2,4625,baseline,192.0.2.10,fixture-node,mini.lab,3,2",
    "3,4625,baseline,192.0.2.10,fixture-node,mini.lab,3,3",
    "4,4624,baseline,192.0.2.10,fixture-node,mini.lab,3,4",
    "1804,4624,isolated_success,192.0.2.10,fixture-node,mini.lab,3,1",
    "3601,4625,insufficient_failures,192.0.2.10,fixture-node,mini.lab,3,1",
    "3602,4625,insufficient_failures,192.0.2.10,fixture-node,mini.lab,3,2",
    "3604,4624,insufficient_failures,192.0.2.10,fixture-node,mini.lab,3,3",
    "5401,4624,failures_after_success,192.0.2.10,fixture-node,mini.lab,3,1",
    "5402,4625,failures_after_success,192.0.2.10,fixture-node,mini.lab,3,2",
    "5403,4625,failures_after_success,192.0.2.10,fixture-node,mini.lab,3,3",
    "5404,4625,failures_after_success,192.0.2.10,fixture-node,mini.lab,3,4",
    "7201,4625,other,192.0.2.10,fixture-node,mini.lab,3,1",
    "7202,4625,other,192.0.2.10,fixture-node,mini.lab,3,2",
    "7203,4625,other,192.0.2.10,fixture-node,mini.lab,3,3",
    "7204,4624,different_user,192.0.2.10,fixture-node,mini.lab,3,4",
    "9001,4625,different_source,192.0.2.11,fixture-node,mini.lab,3,1",
    "9002,4625,different_source,192.0.2.11,fixture-node,mini.lab,3,2",
    "9003,4625,different_source,192.0.2.11,fixture-node,mini.lab,3,3",
    "9004,4624,different_source,192.0.2.10,fixture-node,mini.lab,3,4",
    "10801,4625,different_host,192.0.2.10,other-node,mini.lab,3,1",
    "10802,4625,different_host,192.0.2.10,other-node,mini.lab,3,2",
    "10803,4625,different_host,192.0.2.10,other-node,mini.lab,3,3",
    "10804,4624,different_host,192.0.2.10,fixture-node,mini.lab,3,4",
    "12601,4625,repeat_success,192.0.2.10,fixture-node,mini.lab,3,1",
    "12602,4625,repeat_success,192.0.2.10,fixture-node,mini.lab,3,2",
    "12603,4625,repeat_success,192.0.2.10,fixture-node,mini.lab,3,3",
    "12604,4624,repeat_success,192.0.2.10,fixture-node,mini.lab,3,4",
    "12605,4624,repeat_success,192.0.2.10,fixture-node,mini.lab,3,5",
    "14404,4625,all_tied,192.0.2.10,fixture-node,mini.lab,3,1",
    "14404,4625,all_tied,192.0.2.10,fixture-node,mini.lab,3,2",
    "14404,4625,all_tied,192.0.2.10,fixture-node,mini.lab,3,3",
    "14404,4624,all_tied,192.0.2.10,fixture-node,mini.lab,3,4",
    "16201,4625,partial_tie,192.0.2.10,fixture-node,mini.lab,3,1",
    "16202,4625,partial_tie,192.0.2.10,fixture-node,mini.lab,3,2",
    "16204,4625,partial_tie,192.0.2.10,fixture-node,mini.lab,3,3",
    "16204,4624,partial_tie,192.0.2.10,fixture-node,mini.lab,3,4",
    "18001,4625,within_599s,192.0.2.10,fixture-node,mini.lab,3,1",
    "18002,4625,within_599s,192.0.2.10,fixture-node,mini.lab,3,2",
    "18003,4625,within_599s,192.0.2.10,fixture-node,mini.lab,3,3",
    "18600,4624,within_599s,192.0.2.10,fixture-node,mini.lab,3,4",
    "19801,4625,exactly_600s,192.0.2.10,fixture-node,mini.lab,3,1",
    "19802,4625,exactly_600s,192.0.2.10,fixture-node,mini.lab,3,2",
    "19803,4625,exactly_600s,192.0.2.10,fixture-node,mini.lab,3,3",
    "20401,4624,exactly_600s,192.0.2.10,fixture-node,mini.lab,3,4",
    "21601,4625,outside_601s,192.0.2.10,fixture-node,mini.lab,3,1",
    "21602,4625,outside_601s,192.0.2.10,fixture-node,mini.lab,3,2",
    "21603,4625,outside_601s,192.0.2.10,fixture-node,mini.lab,3,3",
    "22202,4624,outside_601s,192.0.2.10,fixture-node,mini.lab,3,4",
    "23401,4624,prior_success_blocks,192.0.2.10,fixture-node,mini.lab,3,1",
    "23402,4625,prior_success_blocks,192.0.2.10,fixture-node,mini.lab,3,2",
    "23403,4625,prior_success_blocks,192.0.2.10,fixture-node,mini.lab,3,3",
    "23404,4625,prior_success_blocks,192.0.2.10,fixture-node,mini.lab,3,4",
    "23405,4624,prior_success_blocks,192.0.2.10,fixture-node,mini.lab,3,5",
    "25201,4625,new_window_rearms,192.0.2.10,fixture-node,mini.lab,3,1",
    "25202,4625,new_window_rearms,192.0.2.10,fixture-node,mini.lab,3,2",
    "25203,4625,new_window_rearms,192.0.2.10,fixture-node,mini.lab,3,3",
    "25204,4624,new_window_rearms,192.0.2.10,fixture-node,mini.lab,3,4",
    "25802,4625,new_window_rearms,192.0.2.10,fixture-node,mini.lab,3,5",
    "25803,4625,new_window_rearms,192.0.2.10,fixture-node,mini.lab,3,6",
    "25804,4625,new_window_rearms,192.0.2.10,fixture-node,mini.lab,3,7",
    "25805,4624,new_window_rearms,192.0.2.10,fixture-node,mini.lab,3,8",
    "27001,4625,domain_alias,192.0.2.10,fixture-node,mini.lab,3,1",
    "27002,4625,domain_alias,192.0.2.10,fixture-node,mini.lab,3,2",
    "27003,4625,domain_alias,192.0.2.10,fixture-node,mini.lab,3,3",
    "27004,4624,domain_alias,192.0.2.10,fixture-node,MINILAB,3,4",
    "28801,4625,padded_domain_alias,192.0.2.10,fixture-node,  MiNiLaB  ,3,1",
    "28802,4625,padded_domain_alias,192.0.2.10,fixture-node,  MiNiLaB  ,3,2",
    "28803,4625,padded_domain_alias,192.0.2.10,fixture-node,  MiNiLaB  ,3,3",
    "28804,4624,padded_domain_alias,192.0.2.10,fixture-node,mini.lab,3,4",
    "30601,4625,different_domain,192.0.2.10,fixture-node,other.lab,3,1",
    "30602,4625,different_domain,192.0.2.10,fixture-node,other.lab,3,2",
    "30603,4625,different_domain,192.0.2.10,fixture-node,other.lab,3,3",
    "30604,4624,different_domain,192.0.2.10,fixture-node,mini.lab,3,4",
    "32401,4625,different_logon_type,192.0.2.10,fixture-node,mini.lab,10,1",
    "32402,4625,different_logon_type,192.0.2.10,fixture-node,mini.lab,10,2",
    "32403,4625,different_logon_type,192.0.2.10,fixture-node,mini.lab,10,3",
    "32404,4624,different_logon_type,192.0.2.10,fixture-node,mini.lab,3,4",
    "34201,4625,missing_domain,192.0.2.10,fixture-node,-,3,1",
    "34202,4625,missing_domain,192.0.2.10,fixture-node,-,3,2",
    "34203,4625,missing_domain,192.0.2.10,fixture-node,-,3,3",
    "34204,4624,missing_domain,192.0.2.10,fixture-node,-,3,4"
)
| mvexpand fixture
| eval cols=split(fixture,","), _time=1700000000+tonumber(mvindex(cols,0))
| eval EventCode=tonumber(mvindex(cols,1)), TargetUserName=mvindex(cols,2), IpAddress=mvindex(cols,3), Computer=mvindex(cols,4), TargetDomainName=mvindex(cols,5), LogonType=tonumber(mvindex(cols,6)), EventRecordID=tonumber(mvindex(cols,7))
```

#### DET-09 expanded input

```spl
| makeresults
| eval fixture=mvappend(
    "1,Failed,baseline,192.0.2.10,fixture-node,password",
    "2,Failed,baseline,192.0.2.10,fixture-node,password",
    "3,Failed,baseline,192.0.2.10,fixture-node,password",
    "4,Accepted,baseline,192.0.2.10,fixture-node,password",
    "1804,Accepted,isolated_success,192.0.2.10,fixture-node,password",
    "3601,Failed,insufficient_failures,192.0.2.10,fixture-node,password",
    "3602,Failed,insufficient_failures,192.0.2.10,fixture-node,password",
    "3604,Accepted,insufficient_failures,192.0.2.10,fixture-node,password",
    "5401,Accepted,failures_after_success,192.0.2.10,fixture-node,password",
    "5402,Failed,failures_after_success,192.0.2.10,fixture-node,password",
    "5403,Failed,failures_after_success,192.0.2.10,fixture-node,password",
    "5404,Failed,failures_after_success,192.0.2.10,fixture-node,password",
    "7201,Failed,other,192.0.2.10,fixture-node,password",
    "7202,Failed,other,192.0.2.10,fixture-node,password",
    "7203,Failed,other,192.0.2.10,fixture-node,password",
    "7204,Accepted,different_user,192.0.2.10,fixture-node,password",
    "9001,Failed,different_source,192.0.2.11,fixture-node,password",
    "9002,Failed,different_source,192.0.2.11,fixture-node,password",
    "9003,Failed,different_source,192.0.2.11,fixture-node,password",
    "9004,Accepted,different_source,192.0.2.10,fixture-node,password",
    "10801,Failed,different_host,192.0.2.10,other-node,password",
    "10802,Failed,different_host,192.0.2.10,other-node,password",
    "10803,Failed,different_host,192.0.2.10,other-node,password",
    "10804,Accepted,different_host,192.0.2.10,fixture-node,password",
    "12601,Failed,repeat_success,192.0.2.10,fixture-node,password",
    "12602,Failed,repeat_success,192.0.2.10,fixture-node,password",
    "12603,Failed,repeat_success,192.0.2.10,fixture-node,password",
    "12604,Accepted,repeat_success,192.0.2.10,fixture-node,password",
    "12605,Accepted,repeat_success,192.0.2.10,fixture-node,password",
    "14404,Failed,all_tied,192.0.2.10,fixture-node,password",
    "14404,Failed,all_tied,192.0.2.10,fixture-node,password",
    "14404,Failed,all_tied,192.0.2.10,fixture-node,password",
    "14404,Accepted,all_tied,192.0.2.10,fixture-node,password",
    "16201,Failed,partial_tie,192.0.2.10,fixture-node,password",
    "16202,Failed,partial_tie,192.0.2.10,fixture-node,password",
    "16204,Failed,partial_tie,192.0.2.10,fixture-node,password",
    "16204,Accepted,partial_tie,192.0.2.10,fixture-node,password",
    "18001,Failed,within_599s,192.0.2.10,fixture-node,password",
    "18002,Failed,within_599s,192.0.2.10,fixture-node,password",
    "18003,Failed,within_599s,192.0.2.10,fixture-node,password",
    "18600,Accepted,within_599s,192.0.2.10,fixture-node,password",
    "19801,Failed,exactly_600s,192.0.2.10,fixture-node,password",
    "19802,Failed,exactly_600s,192.0.2.10,fixture-node,password",
    "19803,Failed,exactly_600s,192.0.2.10,fixture-node,password",
    "20401,Accepted,exactly_600s,192.0.2.10,fixture-node,password",
    "21601,Failed,outside_601s,192.0.2.10,fixture-node,password",
    "21602,Failed,outside_601s,192.0.2.10,fixture-node,password",
    "21603,Failed,outside_601s,192.0.2.10,fixture-node,password",
    "22202,Accepted,outside_601s,192.0.2.10,fixture-node,password",
    "23401,Accepted,prior_success_blocks,192.0.2.10,fixture-node,password",
    "23402,Failed,prior_success_blocks,192.0.2.10,fixture-node,password",
    "23403,Failed,prior_success_blocks,192.0.2.10,fixture-node,password",
    "23404,Failed,prior_success_blocks,192.0.2.10,fixture-node,password",
    "23405,Accepted,prior_success_blocks,192.0.2.10,fixture-node,password",
    "25201,Failed,new_window_rearms,192.0.2.10,fixture-node,password",
    "25202,Failed,new_window_rearms,192.0.2.10,fixture-node,password",
    "25203,Failed,new_window_rearms,192.0.2.10,fixture-node,password",
    "25204,Accepted,new_window_rearms,192.0.2.10,fixture-node,password",
    "25802,Failed,new_window_rearms,192.0.2.10,fixture-node,password",
    "25803,Failed,new_window_rearms,192.0.2.10,fixture-node,password",
    "25804,Failed,new_window_rearms,192.0.2.10,fixture-node,password",
    "25805,Accepted,new_window_rearms,192.0.2.10,fixture-node,password",
    "27001,Failed,public_key,192.0.2.10,fixture-node,password",
    "27002,Failed,public_key,192.0.2.10,fixture-node,password",
    "27003,Failed,public_key,192.0.2.10,fixture-node,password",
    "27004,Accepted,public_key,192.0.2.10,fixture-node,publickey",
    "28801,Failed,password_then_publickey,192.0.2.10,fixture-node,password",
    "28802,Failed,password_then_publickey,192.0.2.10,fixture-node,password",
    "28803,Failed,password_then_publickey,192.0.2.10,fixture-node,password",
    "28804,Accepted,password_then_publickey,192.0.2.10,fixture-node,password",
    "28805,Accepted,password_then_publickey,192.0.2.10,fixture-node,publickey",
    "30601,Failed,publickey_then_password,192.0.2.10,fixture-node,password",
    "30602,Failed,publickey_then_password,192.0.2.10,fixture-node,password",
    "30603,Failed,publickey_then_password,192.0.2.10,fixture-node,password",
    "30604,Accepted,publickey_then_password,192.0.2.10,fixture-node,publickey",
    "30605,Accepted,publickey_then_password,192.0.2.10,fixture-node,password",
    "32401,Failed,Username_Case,192.0.2.10,fixture-node,password",
    "32402,Failed,Username_Case,192.0.2.10,fixture-node,password",
    "32403,Failed,Username_Case,192.0.2.10,fixture-node,password",
    "32404,Accepted,username_case,192.0.2.10,fixture-node,password",
    "34201,Failed,failed_publickey_not_counted,192.0.2.10,fixture-node,publickey",
    "34202,Failed,failed_publickey_not_counted,192.0.2.10,fixture-node,password",
    "34203,Failed,failed_publickey_not_counted,192.0.2.10,fixture-node,password",
    "34204,Accepted,failed_publickey_not_counted,192.0.2.10,fixture-node,password"
)
| mvexpand fixture
| eval cols=split(fixture,","), _time=1700000000+tonumber(mvindex(cols,0))
| eval host=mvindex(cols,4)
| eval _raw="sshd[100]: ".mvindex(cols,1)." ".mvindex(cols,5)." for ".mvindex(cols,2)." from ".mvindex(cols,3)." port 22222 ssh2"
| search sshd ("Failed password for" OR "Accepted password for" OR "Accepted publickey for")
```
