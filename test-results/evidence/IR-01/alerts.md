# IR-01 — Triggered alerts and retained scheduled results

Source: Splunk Web → Activity → Triggered Alerts, **All apps / all owners / all severities / all alerts**, reviewed 2026-12-20 UTC. All entries below were scheduled, per-result alerts in the `search` app. The alert name is the saved search name. Job bounds and result counts came from the original SID; listed fields are sanitized extracts from that SID's retained results, not raw events or replay results. The index/sourcetype of underlying events are not intrinsic to trigger records; see [query and provenance notes](queries.md). Time ranges are inclusive earliest and exclusive latest.

## EV-IR01-01

**DET-01 - Multiple Failed Windows Logons** — trigger 2026-12-13T16:10:01Z, alert severity **Medium**. SID: `scheduler__admin__search__RMD5b35f888c7d88b040_at_1797178200_811`.

- Job bounds: `2026-12-13T16:03:00.000Z` to `2026-12-13T16:09:00.000Z`.
- Job result count: **2**; rows returned by retained-results endpoint: **2**.

- event/bucket UTC: 2026-12-13T16:08:31.995Z; source IP: 192.168.1.103; target: dc01.mini.lab; account: mini.lab\administrator; logon type: 3; event count: 3; first seen: 2026-12-13T16:08:31.918Z; last seen: 2026-12-13T16:08:31.995Z.
- event/bucket UTC: 2026-12-13T16:08:16.823Z; source IP: 192.168.1.103; target: ws01.mini.lab; account: mini.lab\administrator; logon type: 3; event count: 3; first seen: 2026-12-13T16:08:16.727Z; last seen: 2026-12-13T16:08:16.823Z.

## EV-IR01-02

**DET-02 - Successful Windows Logon After Failures** — trigger 2026-12-13T16:10:02Z, alert severity **High**. SID: `scheduler__admin__search__RMD588322799c3fbd565_at_1797178200_818`.

- Job bounds: `2026-12-13T15:58:00.000Z` to `2026-12-13T16:09:00.000Z`.
- Job result count: **2**; rows returned by retained-results endpoint: **2**.

- event/bucket UTC: 2026-12-13T16:08:32.066Z; source IP: 192.168.1.103; target: dc01.mini.lab; account: mini.lab\administrator; logon type: 3; failure count at success: 4; event count: 5; first seen: 2026-12-13T16:08:31.918Z; last seen: 2026-12-13T16:08:32.066Z.
- event/bucket UTC: 2026-12-13T16:08:16.913Z; source IP: 192.168.1.103; target: ws01.mini.lab; account: mini.lab\administrator; logon type: 3; failure count at success: 4; event count: 5; first seen: 2026-12-13T16:08:16.727Z; last seen: 2026-12-13T16:08:16.913Z.

## EV-IR01-03

**DET-02 - Successful Windows Logon After Failures** — trigger 2026-12-14T15:04:01Z, alert severity **High**. SID: `scheduler__admin__search__RMD588322799c3fbd565_at_1797260640_4836`.

- Job bounds: `2026-12-14T14:52:00.000Z` to `2026-12-14T15:03:00.000Z`.
- Job result count: **2**; rows returned by retained-results endpoint: **2**.

- event/bucket UTC: 2026-12-14T15:02:32.694Z; source IP: 192.168.1.103; target: dc01.mini.lab; account: mini.lab\administrator; logon type: 3; failure count at success: 15; event count: 16; first seen: 2026-12-14T15:02:31.648Z; last seen: 2026-12-14T15:02:32.694Z.
- event/bucket UTC: 2026-12-14T15:02:15.799Z; source IP: 192.168.1.103; target: ws01.mini.lab; account: mini.lab\administrator; logon type: 3; failure count at success: 15; event count: 16; first seen: 2026-12-14T15:02:15.106Z; last seen: 2026-12-14T15:02:15.799Z.

## EV-IR01-04

**DET-01 - Multiple Failed Windows Logons** — trigger 2026-12-14T15:04:02Z, alert severity **Medium**. SID: `scheduler__admin__search__RMD5b35f888c7d88b040_at_1797260640_4839`.

- Job bounds: `2026-12-14T14:57:00.000Z` to `2026-12-14T15:03:00.000Z`.
- Job result count: **2**; rows returned by retained-results endpoint: **2**.

- event/bucket UTC: 2026-12-14T15:02:31.779Z; source IP: 192.168.1.103; target: dc01.mini.lab; account: mini.lab\administrator; logon type: 3; event count: 3; first seen: 2026-12-14T15:02:31.648Z; last seen: 2026-12-14T15:02:31.779Z.
- event/bucket UTC: 2026-12-14T15:02:15.198Z; source IP: 192.168.1.103; target: ws01.mini.lab; account: mini.lab\administrator; logon type: 3; event count: 3; first seen: 2026-12-14T15:02:15.106Z; last seen: 2026-12-14T15:02:15.198Z.
