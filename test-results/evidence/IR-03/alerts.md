# IR-03 — Triggered alerts and retained scheduled results

Source: Splunk Web → Activity → Triggered Alerts, **All apps / all owners / all severities / all alerts**, reviewed 2026-12-20 UTC. All entries below were scheduled, per-result alerts in the `search` app. The alert name is the saved search name. Job bounds and result counts came from the original SID; listed fields are sanitized extracts from that SID's retained results, not raw events or replay results. The index/sourcetype of underlying events are not intrinsic to trigger records; see [query and provenance notes](queries.md). Time ranges are inclusive earliest and exclusive latest.

## EV-IR03-01

**DET-06 - New Local User Account Created** — trigger 2026-12-20T05:57:01Z, alert severity **Medium**. SID: `scheduler__admin__search__RMD590e55d642f36ea11_at_1797746220_1211`.

- Job bounds: `2026-12-20T05:55:00.000Z` to `2026-12-20T05:56:00.000Z`.
- Job result count: **1**; rows returned by retained-results endpoint: **1**.

- event/bucket UTC: 2026-12-20T05:55:58.025Z; target: ws01.mini.lab; account: WS01\SOCLAB_125554; event count: 1; first seen: 2026-12-20T05:55:58.025Z; last seen: 2026-12-20T05:55:58.025Z; actor: MINILAB\Administrator; created SID: S-1-5-21-422755585-2010152219-4089141449-1004.

## EV-IR03-02

**DET-07 - User Added to Local Administrators** — trigger 2026-12-20T05:58:01Z, alert severity **High**. SID: `scheduler__admin__search__RMD54f75148fda8143d4_at_1797746280_1228`.

- Job bounds: `2026-12-20T05:56:00.000Z` to `2026-12-20T05:57:00.000Z`.
- Job result count: **1**; rows returned by retained-results endpoint: **1**.

- event/bucket UTC: 2026-12-20T05:56:42.859Z; target: ws01.mini.lab; event count: 1; first seen: 2026-12-20T05:56:42.859Z; last seen: 2026-12-20T05:56:42.859Z; actor: MINILAB\Administrator; member SID: S-1-5-21-422755585-2010152219-4089141449-1004; member name field: -; group: Administrators; group SID: S-1-5-32-544.
