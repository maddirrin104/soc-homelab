# ET Open candidate rulesets

**Deployment status: unverified.** Category filenames below were checked against the provider's [ET Open Suricata 7.0.0 feed directory](https://rules.emergingthreats.net/open/suricata-7.0.0/rules/) as a reference snapshot, not as a claim about the lab engine version or the aliases your OPNsense exposes. The provider publishes **botcc.rules**, not **emerging-botcc.rules** in that directory. See [ET category definitions](https://community.emergingthreats.net/t/suricata-5-6-7-rule-categories/94). No vendor SID or lab installation state is presumed.

| Requested category / reference file | Purpose and protocol | Cases | Initial | What could qualify for selected Drop after review | False positives / performance |
|---|---|---|---|---|---|
| emerging-exploit.rules | Service-specific exploit signatures; HTTP and other decoded protocols | S09–S12 | Alert | High-confidence application/protocol-specific verified match | Legitimate protocol edge cases; profile high-frequency rules |
| emerging-web_server.rules | Web server attack indicators; HTTP | S09–S11 | Alert | Narrow signature for the actual fixture/service | Benign URL syntax and diagnostic requests; HTTP parsing cost |
| emerging-web_specific_apps.rules | Product-specific application signatures; mostly HTTP | S09–S11 | Alert | SID tied to the installed product, version and direction | Unrelated applications and shared patterns; leave irrelevant rules off |
| emerging-sql.rules | SQL attack and generic SQL activity indicators; rule-dependent HTTP/TCP | S09 | Alert | Specific verified unsafe pattern, not generic SQL words | Normal search/SQL traffic; watch regex-heavy matches |
| emerging-scan.rules | Reconnaissance patterns; TCP/UDP/IP, rule-dependent | S12 | Alert | Only a verified narrow indicator, not generic service discovery | Inventory/health checks; bursts and threshold state |
| emerging-netbios.rules | NetBIOS/SMB-related traffic; TCP/UDP, rule-dependent | S12 | Alert | Validated SID scoped to relevant visible SMB behavior | Normal Windows share and discovery traffic; parser/flow load |
| emerging-rpc.rules | RPC indicators and activity; TCP/UDP, rule-dependent | S12 | Alert | Specific verified RPC match instead of generic RPC | Windows administration/printing; track connection load |
| emerging-shellcode.rules | Byte-pattern indicators; TCP/UDP/raw buffers as applicable | S11 | Alert | Specific validated SID with strong contextual constraints | Coincidental bytes and broad pattern inspection cost |
| emerging-malware.rules | Malware-related artifacts/traffic; HTTP, DNS, TLS and others | S13 | Alert | Confirmed case-specific indicator and owner review | Shared infrastructure, benign strings; high-volume matching |
| emerging-dns.rules | DNS anomaly and malicious indicator coverage; DNS over visible UDP/TCP | S13 context only | Alert | Verified DNS-specific SID, not used for the HTTP marker | Resolver/CDN traffic; busy resolvers and encrypted DNS visibility |
| emerging-hunting.rules | Exploratory detections; multiple application protocols | S13 | Alert | None by default; treat as analyst context | Expected higher noise, broad content and event volume |
| botcc.rules (requested emerging-botcc) | Destination reputation / bot infrastructure; IP/TCP/UDP as listed | S13 | Alert | Fresh, independently validated indicator only; no private lab marker inference | Reallocated/shared IPs, stale data; update churn and table size |

## Download and confirm exact rules

1. **[OPNSENSE]** In Services → Intrusion Detection → Administration → Download (names are version dependent), locate **ET Open**, not ET Pro/Telemetry. Enable only candidate downloads approved for the case and use the version's download/update action; record the actual provider, feed/ruleset release or timestamp, enabled category labels and installed engine version. If a category is absent, verify the exact distribution or plugin support on the installed version; do not install arbitrary third-party feeds.
2. Open **Rules** and filter using the actually installed policy/category. Search title keywords and then the exact SID. Verify revision, direction, app protocol, relevant buffer, deployment metadata, enabled state and effective action. Compare against the matched policy after applying. A category downloaded does not imply a particular rule is enabled or that vendor default is Alert.
3. Limit selection to the case, leave existing operational rules alone, and keep the candidate SID in Alert until [policy review](rule-policies.md). Record negative controls before considering Drop. A query for historical alerts is not a rule inventory: no rows means no observed matches, not absence of installed rules.
4. For this documentation's live benign trials, the matching SID is the corresponding unused **local SID**. The ET columns guide offline evidence review, not replacement of a local marker or a requirement to find an ET hit on benign input.
