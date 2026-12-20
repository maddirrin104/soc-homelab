# IR-04 — Triggered alerts and retained scheduled results

Source: Splunk Web → Activity → Triggered Alerts, **All apps / all owners / all severities / all alerts**, reviewed 2026-12-20 UTC. All entries below were scheduled, per-result alerts in the `search` app. The alert name is the saved search name. Job bounds and result counts came from the original SID; listed fields are sanitized extracts from that SID's retained results, not raw events or replay results. The index/sourcetype of underlying events are not intrinsic to trigger records; see [query and provenance notes](queries.md). Time ranges are inclusive earliest and exclusive latest.

## EV-IR04-01

**DET-08 - Multiple Failed SSH Logins** — trigger 2026-12-20T06:03:02Z, alert severity **Medium**. SID: `scheduler__admin__search__RMD5ee92c15dcc648852_at_1797746580_1276`.

- Job bounds: `2026-12-20T05:56:00.000Z` to `2026-12-20T06:02:00.000Z`.
- Job result count: **1**; rows returned by retained-results endpoint: **1**.

- event/bucket UTC: 2026-12-20T06:01:10.496Z; source IP: 192.168.1.103; target: dmz; account: root; event count: 3; first seen: 2026-12-20T06:00:50.774Z; last seen: 2026-12-20T06:01:10.496Z.

## EV-IR04-02

**DET-09 - Successful SSH Login After Failures** — trigger 2026-12-20T06:03:02Z, alert severity **High**. SID: `scheduler__admin__search__RMD57477584a60283d70_at_1797746580_1277`.

- Job bounds: `2026-12-20T05:51:00.000Z` to `2026-12-20T06:02:00.000Z`.
- Job result count: **1**; rows returned by retained-results endpoint: **1**.

- event/bucket UTC: 2026-12-20T06:01:51.670Z; source IP: 192.168.1.103; target: dmz; account: root; failure count at success: 6; SSH accepted method: password; event count: 7; first seen: 2026-12-20T06:00:50.774Z; last seen: 2026-12-20T06:01:51.670Z.

## EV-IR04-03

**DET-08 - Multiple Failed SSH Logins** — trigger 2026-12-20T06:07:02Z, alert severity **Medium**. SID: `scheduler__admin__search__RMD5ee92c15dcc648852_at_1797746820_1316`.

- Job bounds: `2026-12-20T06:00:00.000Z` to `2026-12-20T06:06:00.000Z`.
- Job result count: **2**; rows returned by retained-results endpoint: **1**. The returned subset does not account for every job result.

- event/bucket UTC: 2026-12-20T06:05:13.902Z; source IP: 192.168.1.103; target: dmz; account: testuser; event count: 3; first seen: 2026-12-20T06:05:13.900Z; last seen: 2026-12-20T06:05:13.902Z.

## EV-IR04-04

**DET-08 - Multiple Failed SSH Logins** — trigger 2026-12-20T06:09:00Z, alert severity **Medium**. SID: `scheduler__admin__search__RMD5ee92c15dcc648852_at_1797746940_1337`.

- Job bounds: `2026-12-20T06:02:00.000Z` to `2026-12-20T06:08:00.000Z`.
- Job result count: **1**; rows returned by retained-results endpoint: **1**.

- event/bucket UTC: 2026-12-20T06:05:40.515Z; source IP: 192.168.1.103; target: dmz; account: root; event count: 3; first seen: 2026-12-20T06:05:40.511Z; last seen: 2026-12-20T06:05:40.515Z.

## EV-IR04-05

**DET-08 - Multiple Failed SSH Logins** — trigger 2026-12-20T06:12:03Z, alert severity **Medium**. SID: `scheduler__admin__search__RMD5ee92c15dcc648852_at_1797747120_1374`.

- Job bounds: `2026-12-20T06:05:00.000Z` to `2026-12-20T06:11:00.000Z`.
- Job result count: **2**; rows returned by retained-results endpoint: **1**. The returned subset does not account for every job result.

- event/bucket UTC: 2026-12-20T06:05:13.902Z; source IP: 192.168.1.103; target: dmz; account: testuser; event count: 3; first seen: 2026-12-20T06:05:13.900Z; last seen: 2026-12-20T06:05:13.902Z.

## EV-IR04-06

**DET-09 - Successful SSH Login After Failures** — trigger 2026-12-20T06:14:01Z, alert severity **High**. SID: `scheduler__admin__search__RMD57477584a60283d70_at_1797747240_1390`.

- Job bounds: `2026-12-20T06:02:00.000Z` to `2026-12-20T06:13:00.000Z`.
- Job result count: **1**; rows returned by retained-results endpoint: **1**.

- event/bucket UTC: 2026-12-20T06:05:47.508Z; source IP: 192.168.1.103; target: dmz; account: root; failure count at success: 12; SSH accepted method: password; event count: 13; first seen: 2026-12-20T06:05:40.511Z; last seen: 2026-12-20T06:05:47.508Z.

## EV-IR04-07

**DET-10 - Potential Multi-Port Scan** — trigger 2026-12-20T06:36:01Z, alert severity **Medium**. SID: `scheduler__admin__search__RMD51a243e758a6c8aaf_at_1797748560_1614`.

- Job bounds: `2026-12-20T06:30:00.000Z` to `2026-12-20T06:35:00.000Z`.
- Job result count: **2**; rows returned by retained-results endpoint: **2**.

- event/bucket UTC: 2026-12-20T06:30:00.000Z; source IP: 192.168.1.103; target: 10.10.10.2; event count: 3106; first seen: 2026-12-20T06:32:15Z; last seen: 2026-12-20T06:34:26Z; distinct TCP destination ports: 945; destination port sample: 1, 100, 1000, 10000, 10001, 10002, 10003, 10004, 10009, 1001, 10010, 10012; firewall actions: block, pass; interfaces: vtnet0, vtnet1.
- Bucket 2026-12-20T06:30:00.000Z: [non-lab source IP redacted] → 192.168.1.100; 16 distinct TCP destination ports, 16 packets, action(s) block. Excluded from the S07 assessment.

## EV-IR04-08

**DET-10 - Potential Multi-Port Scan** — trigger 2026-12-20T06:46:01Z, alert severity **Medium**. SID: `scheduler__admin__search__RMD51a243e758a6c8aaf_at_1797749160_1717`.

- Job bounds: `2026-12-20T06:40:00.000Z` to `2026-12-20T06:45:00.000Z`.
- Job result count: **1**; rows returned by retained-results endpoint: **1**.

- Bucket 2026-12-20T06:40:00.000Z: [non-lab source IP redacted] → 192.168.1.100; 36 distinct TCP destination ports, 36 packets, action(s) block. Excluded from the S07 assessment.

## EV-IR04-09

**DET-10 - Potential Multi-Port Scan** — trigger 2026-12-20T07:41:01Z, alert severity **Medium**. SID: `scheduler__admin__search__RMD51a243e758a6c8aaf_at_1797752460_2289`.

- Job bounds: `2026-12-20T07:35:00.000Z` to `2026-12-20T07:40:00.000Z`.
- Job result count: **1**; rows returned by retained-results endpoint: **1**.

- Bucket 2026-12-20T07:35:00.000Z: [non-lab source IP redacted] → 192.168.1.100; 13 distinct TCP destination ports, 13 packets, action(s) block. Excluded from the S07 assessment.

## EV-IR04-10

**DET-11 - Suricata HTTP Probe IDS Alert** — trigger 2026-12-20T07:48:01Z, alert severity **Info**. SID: `scheduler__admin__search__RMD51c0a7d6af771464a_at_1797752880_2366`.

- Job bounds: `2026-12-20T07:46:00.000Z` to `2026-12-20T07:47:00.000Z`.
- Job result count: **1**; rows returned by retained-results endpoint: **1**.

- event/bucket UTC: 2026-12-20T07:46:12.622Z; source IP: 192.168.1.103; target: 10.10.10.2; event count: 1; first seen: 2026-12-20T07:46:12.622Z; last seen: 2026-12-20T07:46:12.622Z; signature ID: 1000001; signature: SOC-LAB synthetic HTTP marker; EVE action: allowed; source port: 59870; destination port: 80; marker URI: /soclab-ids-1000001; signature provenance field: unverified.

## EV-IR04-11

**DET-10 - Potential Multi-Port Scan** — trigger 2026-12-20T08:56:01Z, alert severity **Medium**. SID: `scheduler__admin__search__RMD51a243e758a6c8aaf_at_1797756960_12`.

- Job bounds: `2026-12-20T08:50:00.000Z` to `2026-12-20T08:55:00.000Z`.
- Job result count: **1**; rows returned by retained-results endpoint: **1**.

- Bucket 2026-12-20T08:50:00.000Z: [non-lab source IP redacted] → 192.168.1.100; 58 distinct TCP destination ports, 58 packets, action(s) block. Excluded from the S07 assessment.

## EV-IR04-12

**DET-12 - Suspicious HTTP Path Probing** — trigger 2026-12-20T09:11:02Z, alert severity **Medium**. SID: `scheduler__admin__search__RMD5fa50c0cfbe1e7e66_at_1797757860_169`.

- Job bounds: `2026-12-20T09:05:00.000Z` to `2026-12-20T09:10:00.000Z`.
- Job result count: **1**; rows returned by retained-results endpoint: **1**.

- event/bucket UTC: 2026-12-20T09:05:00.000Z; source IP: 192.168.1.103; target: 10.10.10.2; event count: 12; first seen: 2026-12-20T09:06:10.803Z; last seen: 2026-12-20T09:09:41.486Z; destination port: 80; distinct paths: 2; HTTP paths: /admin/soclab-alpha, /admin/soclab-beta; methods: GET; statuses: 404; HTTP Host: 10.10.10.2.
