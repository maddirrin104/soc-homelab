# Validation matrix

Statuses are based only on stored evidence. **UNTESTED** means no live positive/negative Splunk execution is documented. **PASS** requires raw event, matching SPL output, sanitized evidence link and negative/boundary review. **FAIL** requires a documented executed test that missed expected behavior. **BLOCKED** requires an established missing prerequisite. Synthetic passes are noted separately from live evidence and do not override a live telemetry blocker.

| Rule | Positive | Negative / benign | Boundary / edge | Expected output check | Status | Evidence |
|---|---|---|---|---|---|---|
| DET-01 | S01 ≥3 same tuple | 1–2 failures | 5m edge; domain missing | third failure, count=3, tuple | UNTESTED | none |
| DET-02 | PASS: two WS01 sequences; DC01 BLOCKED | Synthetic PASS: isolated success, threshold, ordering and tuple isolation | Synthetic PASS: aliases, ties, 10m cutoff and repeated success | first success after prior failures | PASS (WS01 scope) | [Regression](../test-results/evidence/detection-regression.md#post-fix-verification) |
| DET-03 | S03 encoded PowerShell | ordinary PowerShell | aliases; malformed argument | command line + GUID | UNTESTED | none |
| DET-04 | S03 PowerShell → cmd | direct cmd | missing parent; GUID mismatch | guid_verified child | UNTESTED | none |
| DET-05 | S04 encoded PowerShell task action | ordinary task, including plain PowerShell | missing XML; renamed binary | classification + actor/task | UNTESTED | none |
| DET-06 | S05 local account | domain account / old logon | host rename; missing domain | created user distinct from actor | UNTESTED | none |
| DET-07 | S05 add to Administrators | add to other group | localized name; absent MemberSid | group SID + actor/member | UNTESTED | none |
| DET-08 | S06 ≥3 SSH failures | 1–2 failures | case; 5m; IPv6 | exact-case user, count=3 | UNTESTED | none |
| DET-09 | Synthetic PASS: password and public key; historical SSH BLOCKED | Synthetic PASS: isolated success, threshold, ordering and tuple isolation | Synthetic PASS: ties, 10m cutoff and repeated success across methods | accepted method and correlation type preserved | BLOCKED (live SSH) | [Regression](../test-results/evidence/detection-regression.md#post-fix-verification) |
| DET-10 | S07 ≥10 logged TCP ports | 1–2 normal ports | bucket edge; action/interface/protocol | unique ports and packet context | UNTESTED | none |
| DET-11 | S08 confirmed test signature | ordinary HTTP | SID reassigned; no HTTP context | pipeline purpose, provenance and signature | UNTESTED | none |
| DET-12 | S08 ≥3 requests, ≥2 paths | ordinary paths | encoded path; virtual host; bucket edge | paths, methods, status, host header | UNTESTED | none |

For each run, record UTC start/end, search time bounds, SPL revision, actual index/sourcetype/host, sanitized event ID or excerpt, result count, observed result fields, negative result and interpretation. Use [individual metadata](../rules/DET-01.md) for the detailed test and triage plan of each rule. The [CSV matrix](../test-results/validation-matrix.csv) is a portable status record.
