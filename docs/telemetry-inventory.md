# Telemetry inventory

The plan states that Splunk has received GOAD, Ubuntu DMZ, OPNsense and Suricata logs. This repository contains no sanitized sample events or current Splunk export, so the rows below are **candidate dependencies**, not an observed inventory. Record index, sourcetype, source, host, latest event time, time zone, sample event ID and ingestion lag from live data before narrowing searches.

| Feed | Expected asset / event | Index | Sourcetype | Source | Current verification |
|---|---|---|---|---|---|
| Windows Security | DC01/WS01; 4624, 4625, 4698, 4720, 4732 | windows appears in existing SPL; current use unverified | unverified | XmlWinEventLog:Security or WinEventLog:Security in existing SPL | UNTESTED |
| Sysmon process | WS01; Event ID 1 | windows appears in existing SPL; current use unverified | unverified | Sysmon Operational source variants in existing SPL | UNTESTED |
| Ubuntu SSH | Ubuntu DMZ; failed and accepted sshd events | unverified | unverified | journald or file; unverified | UNTESTED |
| OPNsense filterlog | Firewall TCP source/destination, action and interface | unverified | unverified | unverified | UNTESTED |
| Suricata EVE alert | Signature, source/destination and HTTP context | suricata_ids appears in existing SPL; current use unverified | unverified | unverified | UNTESTED |
| Suricata EVE http | URL, host header, method, status if emitted | suricata_ids appears in existing SPL; current use unverified | unverified | unverified | UNTESTED |
| Web access log | Optional corroboration for DET-12 | unverified | unverified | unverified | UNTESTED |

Run a bounded discovery search in Splunk: index=* earliest=-24h | stats count latest(_time) as latest_event by index sourcetype source host. This is an inventory query, not a scheduled detection. Check each feed with a small raw sample and record the actual field paths in [field mapping](field-mapping.md). Verify clock skew and ingestion lag, and ensure firewall/IDS events reflect the intended interface and NAT stage.
