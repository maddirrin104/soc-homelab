# IR-03 — WS01 Security records

Source: Splunk Search & Reporting; sanitized extracted fields from indexed Windows Security records (not scheduled-job results). Index `windows`, sourcetype `XmlWinEventLog`, source `XmlWinEventLog:Security`, event computer `ws01.mini.lab`. Bounds: `2026-12-20T05:55:00.000Z` to `2026-12-20T09:25:00.000Z`; SID `1797759112.828`. See [executed SPL](queries.md#bounded-source-pivots).

All four records identify the same actor, `MINILAB\Administrator`, and actor logon ID `0x165bd6`. The new local account is `WS01\SOCLAB_125554`; SID `S-1-5-21-422755585-2010152219-4089141449-1004`. The group change records have `MemberName=-`, so linkage uses `MemberSid` rather than that display name.

## EV-IR03-03

- Event UTC: `2026-12-20T05:55:58.025Z`; Event ID `4720`; Event record ID `2142473`.
- Target domain/name: `WS01\SOCLAB_125554`; target SID `S-1-5-21-422755585-2010152219-4089141449-1004`.

## EV-IR03-04

- Event UTC: `2026-12-20T05:56:42.859Z`; Event ID `4732`; Event record ID `2142479`.
- Target domain/name: `Builtin\Administrators`; target SID `S-1-5-32-544`.
- Member SID: `S-1-5-21-422755585-2010152219-4089141449-1004`.

## EV-IR03-05

- Event UTC: `2026-12-20T05:58:54.565Z`; Event ID `4733`; Event record ID `2142481`.
- Target domain/name: `Builtin\Administrators`; target SID `S-1-5-32-544`.
- Member SID: `S-1-5-21-422755585-2010152219-4089141449-1004`.

## EV-IR03-06

- Event UTC: `2026-12-20T05:58:56.803Z`; Event ID `4726`; Event record ID `2142483`.
- Target domain/name: `WS01\SOCLAB_125554`; target SID `S-1-5-21-422755585-2010152219-4089141449-1004`.

No matching 4624, 4722 or 4725 was returned in this bounded pivot. This does not establish that the identity was never enabled or used, and does not test other hosts or channels.
