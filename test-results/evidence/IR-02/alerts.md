# IR-02 — Triggered alerts and retained scheduled results

Source: Splunk Web → Activity → Triggered Alerts, **All apps / all owners / all severities / all alerts**, reviewed 2026-12-20 UTC. All entries below were scheduled, per-result alerts in the `search` app. The alert name is the saved search name. Job bounds and result counts came from the original SID; listed fields are sanitized extracts from that SID's retained results, not raw events or replay results. The index/sourcetype of underlying events are not intrinsic to trigger records; see [query and provenance notes](queries.md). Time ranges are inclusive earliest and exclusive latest.

## EV-IR02-01

**DET-03 - PowerShell Encoded Command Execution** — trigger 2026-12-19T16:30:02Z, alert severity **High**. SID: `scheduler__admin__search__RMD5257da8d842c822fd_at_1797697800_1567`.

- Job bounds: `2026-12-19T16:28:00.000Z` to `2026-12-19T16:29:00.000Z`.
- Job result count: **1**; rows returned by retained-results endpoint: **1**.

- event/bucket UTC: 2026-12-19T16:28:50.773Z; target: ws01; account: MINILAB\Administrator; event count: 1; first seen: 2026-12-19T16:28:50.773Z; last seen: 2026-12-19T16:28:50.773Z; image: powershell.exe; parent image: powershell.exe; ProcessGuid: {7270971b-b0c2-6b26-5ddf-000000002300}; ParentProcessGuid: {7270971b-145c-6b1b-990a-000000002300}; argument flags: -NoProfile, -EncodedCommand; decoded benign output (inspected as text): Write-Output 'SOCLAB_S03_ENCODED'.

## EV-IR02-02

**DET-04 - PowerShell Spawning Command Shell** — trigger 2026-12-19T16:31:02Z, alert severity **Medium**. SID: `scheduler__admin__search__RMD525aea58cf09f20cd_at_1797697860_1573`.

- Job bounds: `2026-12-19T16:16:00.000Z` to `2026-12-19T16:30:00.000Z`.
- Job result count: **1**; rows returned by retained-results endpoint: **1**.

- event/bucket UTC: 2026-12-19T16:29:49.882Z; target: ws01; account: MINILAB\Administrator; event count: 2; first seen: 2026-12-19T16:29:46.565Z; last seen: 2026-12-19T16:29:49.882Z; image: cmd.exe; parent image: powershell.exe; ProcessGuid: {7270971b-b0fd-6b26-6adf-000000002300}; ParentProcessGuid: {7270971b-b0fa-6b26-69df-000000002300}; relationship: guid_verified; argument flags: /d, /c; child echo marker: SOCLAB_S03_CHILD.

## EV-IR02-03

**DET-03 - PowerShell Encoded Command Execution** — trigger 2026-12-19T16:32:01Z, alert severity **High**. SID: `scheduler__admin__search__RMD5257da8d842c822fd_at_1797697920_1586`.

- Job bounds: `2026-12-19T16:30:00.000Z` to `2026-12-19T16:31:00.000Z`.
- Job result count: **1**; rows returned by retained-results endpoint: **1**.

- event/bucket UTC: 2026-12-19T16:30:42.234Z; target: dc01; account: MINILAB\Administrator; event count: 1; first seen: 2026-12-19T16:30:42.234Z; last seen: 2026-12-19T16:30:42.234Z; image: powershell.exe; parent image: powershell.exe; ProcessGuid: {678da09f-b132-6b26-1a8a-030000001900}; ParentProcessGuid: {678da09f-181c-6b1b-de8f-020000001900}; argument flags: -NoProfile, -EncodedCommand; decoded benign output (inspected as text): Write-Output 'SOCLAB_S03_ENCODED'.

## EV-IR02-04

**DET-04 - PowerShell Spawning Command Shell** — trigger 2026-12-19T16:32:01Z, alert severity **Medium**. SID: `scheduler__admin__search__RMD525aea58cf09f20cd_at_1797697920_1585`.

- Job bounds: `2026-12-19T16:17:00.000Z` to `2026-12-19T16:31:00.000Z`.
- Job result count: **2**; rows returned by retained-results endpoint: **1**. The returned subset does not account for every job result.

- event/bucket UTC: 2026-12-19T16:30:54.034Z; target: dc01; account: MINILAB\Administrator; event count: 2; first seen: 2026-12-19T16:30:50.802Z; last seen: 2026-12-19T16:30:54.034Z; image: cmd.exe; parent image: powershell.exe; ProcessGuid: {678da09f-b13e-6b26-228a-030000001900}; ParentProcessGuid: {678da09f-b13a-6b26-218a-030000001900}; relationship: guid_verified; argument flags: /d, /c; child echo marker: SOCLAB_S03_CHILD.

## EV-IR02-05

**DET-05 - Suspicious Scheduled Task Creation** — trigger 2026-12-20T05:46:01Z, alert severity **Medium**. SID: `scheduler__admin__search__RMD5e3dc134e948171f4_at_1797745560_1100`.

- Job bounds: `2026-12-20T05:44:00.000Z` to `2026-12-20T05:45:00.000Z`.
- Job result count: **1**; rows returned by retained-results endpoint: **1**.
- The retained row's `severity` field was `high`; the original Triggered Alerts entry displayed **Medium**.

- event/bucket UTC: 2026-12-20T05:44:04.442Z; target: dc01.mini.lab; account: Administrator; event count: 1; first seen: 2026-12-20T05:44:04.442Z; last seen: 2026-12-20T05:44:04.442Z; task: \SOCLAB_S04_20261220124404; actor: MINILAB\Administrator; classification: encoded_powershell_action; task executable: powershell.exe; argument flags: -NoProfile, -EncodedCommand; decoded benign output (inspected as text): Write-Output 'SOCLAB_S04_TASK'.
