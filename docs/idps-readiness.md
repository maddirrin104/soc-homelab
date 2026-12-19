# IDS/IPS readiness — S09–S13

Documentation and public reference checks are complete; runtime readiness is unknown. No endpoint, Splunk UI, OPNsense appliance, share, listener or local Suricata instance was contacted or changed. No empirical blockers or PASS results have been established. Record observed readiness and mark only verified missing conditions BLOCKED.

| Gate | Operator evidence to collect | Affected scenarios |
|---|---|---|
| Network | Confirm routing and stateful return path, interface and NAT stage via already allowed lab transactions; don't assume intra-GOAD transit. | All |
| Versions and capture | Exact OPNsense/Suricata versions, virtual NIC/bridge/VLAN and driver, supported passive/inline modes, matching path capture and rollback console/backup. | All |
| HTTP fixture | Available Ubuntu 18080 TCP, approved non-vulnerable static listener and synthetic files; existing firewall policy allows it only for the test path. | S09–S11 |
| SMB fixture | WS01:445 enabled and approved, valid non-admin test principal and restricted shares, verified SMB2/3 negotiation/name visibility, relevant audit flags/forwarding. | S12 |
| Outbound fixture | Kali 18081 TCP bound locally; expected exact receiver peer, allowable path from WS01, curl.exe and matching synthetic hash. | S13 |
| EVE and rules | Confirm installed rule labels/release, local SID collisions, effective policy/action, relevant EVE event types and exact raw/nested fields. Prove which local actions/verdicts can be forwarded. | All |
| Splunk and evidence | Actual index/idps event granularity, sourcetype/source, sensor/endpoint identities, time offsets, retention and permission to export. Do not assume EVE flow, stats, Sysmon or Ubuntu web logs are indexed. | All |
| Experimental safety | Approved maintenance/test window, owner for rollback, known good benign behavior and baseline, scoped Drop only; no exploit workflow, packet replay or fake data. | All |

## Repository findings

- Current [DET-11](../detections/network/DET-11.spl) and [DET-12](../detections/network/DET-12.spl) use idps, not the outdated candidate index elsewhere in the original docs. DET-11 checks S08 candidate SID 1000001 with HTTP context; the repository has no deployed custom rules export. The new local SID drafts are separate. DET-12 groups sensitive EVE HTTP paths; the new marker paths do not constitute its positive case.
- S01–S08 are preserved; reuse [S08](../scenarios/ATK-08.md) as an optional ingestion smoke check before advanced trials. S12 legitimate SMB is not a failed-login sequence, S09–S11 are not the S08 repeated path probe, and S13 exercises the opposite direction.
- The checked-in saved-search file contains no deployment evidence. No existing rules or deployed alerts were changed. Exact ET filenames were checked against a public version-specific listing, not OPNsense. Use the [candidate inventory](../suricata/enabled-rulesets.md) to confirm live labels and revisions.

Recommended start: prove passive visibility and benign path before enabling any experimental Drop: S09 → S10 → S11 → S12 → S13. If a gate blocks a scenario, record it and proceed only with independent cases.
