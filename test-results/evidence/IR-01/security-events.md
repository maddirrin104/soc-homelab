# IR-01 — WS01 Security records

Source: Splunk Search & Reporting; sanitized extracted fields from indexed Windows Security source events (not scheduled-job results). Index `windows`, sourcetype `XmlWinEventLog`, source `XmlWinEventLog:Security`, event computer `ws01.mini.lab`. The source address for all 4624/4625 records listed below is `192.168.1.103`. Events use logon type 3 (Network), `NTLM` and `NtLmSsp`; 4625 records have Status `0xc000006d` and SubStatus `0xc000006a`. The follow-up 4634 records are paired using `TargetLogonId`; they do not carry the network source in this projection.

## EV-IR01-05

Authentication search bounds: `2026-12-13T15:58:00.000Z` to `2026-12-13T16:09:00.000Z`; SID `1797758966.755`. Session search bounds: `2026-12-13T16:08:00.000Z` to `2026-12-13T16:40:00.000Z`; SID `1797759112.826`. See [executed SPL](queries.md#bounded-source-pivots).

| Event UTC | Event ID | Event record ID | Target domain / account | Target logon ID |
|---|---|---|---|---|
| 2026-12-13T16:08:16.727Z | 4625 | 2138474 | `mini.lab\administrator` | — |
| 2026-12-13T16:08:16.775Z | 4625 | 2138475 | `mini.lab\administrator` | — |
| 2026-12-13T16:08:16.823Z | 4625 | 2138476 | `mini.lab\administrator` | — |
| 2026-12-13T16:08:16.873Z | 4625 | 2138477 | `mini.lab\administrator` | — |
| 2026-12-13T16:08:16.913Z | 4624 | 2138479 | `MINILAB\Administrator` | `0x71d28cf` |
| 2026-12-13T16:08:17.468Z | 4634 | 2138480 | — | `0x71d28cf` |

## EV-IR01-06

Authentication search bounds: `2026-12-14T14:52:00.000Z` to `2026-12-14T15:03:00.000Z`; SID `1797758966.758`. Session search bounds: `2026-12-14T15:02:00.000Z` to `2026-12-14T15:35:00.000Z`; SID `1797759112.827`. See [executed SPL](queries.md#bounded-source-pivots).

| Event UTC | Event ID | Event record ID | Target domain / account | Target logon ID |
|---|---|---|---|---|
| 2026-12-14T15:02:15.106Z | 4625 | 2139030 | `mini.lab\administrator` | — |
| 2026-12-14T15:02:15.151Z | 4625 | 2139031 | `mini.lab\administrator` | — |
| 2026-12-14T15:02:15.198Z | 4625 | 2139032 | `mini.lab\administrator` | — |
| 2026-12-14T15:02:15.242Z | 4625 | 2139033 | `mini.lab\administrator` | — |
| 2026-12-14T15:02:15.291Z | 4625 | 2139034 | `mini.lab\administrator` | — |
| 2026-12-14T15:02:15.338Z | 4625 | 2139035 | `mini.lab\administrator` | — |
| 2026-12-14T15:02:15.384Z | 4625 | 2139036 | `mini.lab\administrator` | — |
| 2026-12-14T15:02:15.430Z | 4625 | 2139037 | `mini.lab\administrator` | — |
| 2026-12-14T15:02:15.474Z | 4625 | 2139038 | `mini.lab\administrator` | — |
| 2026-12-14T15:02:15.519Z | 4625 | 2139039 | `mini.lab\administrator` | — |
| 2026-12-14T15:02:15.566Z | 4625 | 2139040 | `mini.lab\administrator` | — |
| 2026-12-14T15:02:15.628Z | 4625 | 2139041 | `mini.lab\administrator` | — |
| 2026-12-14T15:02:15.671Z | 4625 | 2139042 | `mini.lab\administrator` | — |
| 2026-12-14T15:02:15.713Z | 4625 | 2139043 | `mini.lab\administrator` | — |
| 2026-12-14T15:02:15.758Z | 4625 | 2139044 | `mini.lab\administrator` | — |
| 2026-12-14T15:02:15.799Z | 4624 | 2139046 | `MINILAB\Administrator` | `0x985a95b` |
| 2026-12-14T15:02:16.205Z | 4634 | 2139047 | — | `0x985a95b` |
