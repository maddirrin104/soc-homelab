# Field mapping and live checks

Field names below are candidate extraction names found in existing SPL or known event formats. None is asserted as observed in this deployment. Inspect raw events and field sidebar for each event family before promoting a saved search. Preserve actor/target distinctions.

| Family | Semantic field | Candidate source fields | Used by |
|---|---|---|---|
| Windows auth | target identity | TargetDomainName + TargetUserName; Account_Domain + Account_Name fallback | 01, 02 |
| Windows auth | source IP | IpAddress, Source_Network_Address, src | 01, 02 |
| Windows auth | event target and logon type | Computer/host; LogonType/Logon_Type | 01, 02 |
| Windows account/task | actor | SubjectDomainName + SubjectUserName | 05, 06, 07 |
| Windows account/task | target | TaskName/TaskContent; TargetDomainName/TargetUserName/TargetSid; MemberName/MemberSid; group TargetSid | 05, 06, 07 |
| Sysmon 1 | process lineage | Image, CommandLine, ParentImage, ProcessGuid, ParentProcessGuid, User | 03, 04 |
| sshd | user, source, method/result | _raw regex for Failed/Accepted password/publickey, host, _time | 08, 09 |
| filterlog | network tuple | src_ip/src, dest_ip/dest, dest_port/dst_port/dport | 10 |
| filterlog | packet semantics | protocol/proto, action/pf_action, interface/iface | 10 |
| EVE alert | alert detail | event_type, alert.signature_id, alert.signature, alert.category, alert.severity, alert.action, app_proto, http.url | 11 |
| EVE http | request context | http.url, http.hostname, http.http_method, http.status, http.http_user_agent, src_ip, dest_ip, dest_port | 12 |

## Required inspections

- For Windows auth, compare a paired 4625 and 4624 on the system that actually handles authentication. Confirm target account/domain, source address, LogonType, EventCode and _time. Account_Name may be multivalue and its second element must not be assumed without inspection.
- For Sysmon, verify both parent and child Event ID 1 exist and that the child ParentProcessGuid exactly matches the parent's ProcessGuid. Confirm CommandLine is retained.
- For sshd, verify exact raw message shape from journald or file, username case, IPv4/IPv6, host and accepted authentication method. Once index/source are known, add them to DET-08/09 base searches; current text search is a temporary broad scope without explicit index=*.
- For filterlog, inspect raw CSV and parser output together. Verify whether protocol/proto is a name (tcp) or a number (6), whether action is pass/block/reject, which interface is logged, and that the candidate destination-port field is truly destination rather than source port. DET-10 deliberately does not use the previous unanchored four-field regex because it could misread a packet. Add an exact parser or corrected field names only after sample inspection.
- For Suricata, inspect EVE JSON and confirm actual index, event_type and nested fields. Verify whether HTTP metadata is emitted on alert events and whether HTTP status is present on http events. Confirm signature ID 1000001 belongs to the lab test rule before using DET-11.
- Confirm every event's _time against raw timestamp, time zone and index time; measure ingestion delay before choosing lookbacks.

Useful bounded checks: search the raw family in a short window, then use table _time index sourcetype source host _raw and a separate fieldsummary. Do not store unsanitized raw output in this repository.
