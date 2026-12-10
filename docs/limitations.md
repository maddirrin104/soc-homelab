# Detection limitations and unresolved dependencies

No live Splunk evidence was supplied or generated during this audit. All rules remain UNTESTED. No missing prerequisite has been established from a current live check, so none is marked BLOCKED.

- **Scope:** The seven-day plan's 12 rules are a small lab coverage set. ATT&CK mappings describe compatible behavior, not an observed adversary or successful compromise.
- **Telemetry:** Current indexes, sourcetypes, extracted fields, event volume, audit policy, Sysmon coverage, EVE parser, SSH source and web access forwarding need verification. Existing windows and suricata_ids names are candidates from SPL, not confirmed current configuration.
- **Time:** Authentication order relies on event _time. Clock skew, equal timestamps, late arrival and fixed bucket edges can cause missed or repeated alerts. Proposed schedules and throttles are not deployed.
- **Identity:** Windows account/domain fallback can merge same-named accounts if domain is absent. Linux usernames remain case sensitive. NAT may merge sources or change the IP seen on different sensors.
- **Windows asset role:** DET-06's target-domain/host match is a heuristic for local accounts; confirm WS01 role and distinguish DC01 domain account creation. DET-07 reports the added member separately from the actor.
- **Process and tasks:** DET-04 requires both Sysmon parent and child events with GUIDs. DET-05 only selects a few suspicious task actions; legitimate automation can match and indirect actions can evade.
- **Network:** DET-10 requires validated filterlog field semantics and logged TCP traffic; fixed 5-minute buckets can split a scan. DET-11 is a synthetic IDS pipeline check until signature provenance is confirmed. DET-12 needs visible HTTP fields; Host headers are client supplied, 404 does not prove exploitation, and TLS may hide URIs.
- **Evidence:** Empty scenario, report and saved-search files are placeholders. They must not be used as PASS evidence.
