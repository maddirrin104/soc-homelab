# S06 — SSH Failed Logins Followed by Success

## 2. Objective

Verify the SSH failure threshold and first accepted authentication after prior failures, while preserving the actual authentication method.

## 3. Target detection rules

[DET-08 SPL](../detections/linux/DET-08.spl) ([metadata](../rules/DET-08.md)) and [DET-09 SPL](../detections/linux/DET-09.spl) ([metadata](../rules/DET-09.md)).

## 4. MITRE ATT&CK mapping

T1110.001 — Password Guessing as detection context. T1078 (Valid Accounts) would require evidence of unauthorized use. A public-key success says nothing about whether a password was guessed.

## 5. Source and target assets

Kali (192.168.1.103) to Ubuntu DMZ (10.10.10.2) via the approved OPNsense route. Splunk is 192.168.1.101. Use the exact logged IP and Ubuntu Splunk host to score the detection.

## 6. Prerequisites

An existing reachable lab sshd listener, a dedicated non-admin test user with an authorized password and permission for a harmless no-op command, verified server fingerprint, password authentication available under existing policy and sshd forwarding. Verify PAM/lockout/ban limits and earlier failures before attempting three. A key-only server blocks this password-based sequence; do not enable password auth or change a lockout control.

## 7. Required tools

Kali Bash and the OpenSSH client; Ubuntu console with existing authorization to read journal or auth.log; Splunk Search/alert history.

## 8. Pre-flight checks

**Kali / Bash.** Inspect local routing without sending a test packet. Expect the intended Kali source and next hop for Ubuntu. Confirm the firewall actually sees the flow; this command alone does not prove the full path. Check the configured SSH port and host fingerprint through a trusted lab inventory or the Ubuntu console, and use the previously verified host key. Reserve independent windows for each case.

~~~bash
ip route get 10.10.10.2
~~~

## 9. Attack simulation procedure

**Kali / Bash.** In one session, enter the verified username exactly as recorded and the confirmed SSH port. The array scopes the test to the single Ubuntu host, requires a trusted known-host entry, prevents reuse of an existing connection and selects password authentication with one prompt. Run the final line once per intended event (not in a loop). Enter the intentionally incorrect value for the failures and the valid test credential for the success, only at the prompt. A success runs true and exits; it does not open a shell or change files. Stop if there is no password prompt or the first failure does not produce the expected sshd message.

~~~bash
read -r -p 'Exact case of dedicated SSH test username: ' lab_user
read -r -p 'Confirmed SSH TCP port: ' ssh_port
ssh_test=(-4 -T -p "$ssh_port" -o StrictHostKeyChecking=yes
  -o ControlMaster=no -o ControlPath=none -o ClearAllForwardings=yes
  -o PreferredAuthentications=password -o PubkeyAuthentication=no
  -o KbdInteractiveAuthentication=no -o NumberOfPasswordPrompts=1)
ssh "${ssh_test[@]}" -l "$lab_user" 10.10.10.2 true
~~~

**Ubuntu DMZ / Bash.** With existing log-read permissions, inspect the confirmed sshd journal unit. If the host uses file forwarding instead, read its confirmed auth.log path (the second line is the Ubuntu default, not required if journal suffices). Expect Failed password for and Accepted password for lines for the exact user and source; an sshd message alone does not prove Splunk indexed it.

~~~bash
journalctl -u ssh.service --since '15 minutes ago' --no-pager
sudo tail -n 150 /var/log/auth.log
~~~

## 10. Expected endpoint telemetry

One Failed password for message per verified bad attempt; one later Accepted password for message when using the password variant. A separately authorized key login may instead produce Accepted publickey for and is a different result. Match exact-case user, source address and event host; the extracted ephemeral source port is not a key.

## 11. Splunk raw event verification queries

**Splunk / SPL.** Use the case's absolute time range including at least ten minutes before the expected success and all out-of-window events for a boundary. Inspect the base terms and _raw in the actual sshd source.

~~~spl
index=linux sshd ("Failed password for" OR "Accepted password for" OR "Accepted publickey for")
| sort 0 +_time
| table _time _indextime index sourcetype source host _raw
~~~

**Splunk / SPL.** Verify the regex extracts result, method, account, source IP and port from actual messages. DET-08 uses the Failed password subset of these lines and does not lowercase the account.

~~~spl
index=linux sshd ("Failed password for" OR "Accepted password for" OR "Accepted publickey for")
| rex field=_raw "(?<auth_result>Failed|Accepted) (?<auth_method>password|publickey) for (?:invalid user )?(?<account>[^[:space:]]+) from (?<src_ip>[0-9A-Fa-f:.]+) port (?<src_port>[0-9]+)"
| sort 0 +_time
| table _time host sourcetype source auth_result auth_method account src_ip src_port _raw
~~~

## 12. Detection verification

Run both searches unchanged. DET-08 sorts ascending by _time and emits the event that makes count=3 within rolling 5m, by host/exact-case user/source. Expect a medium row with detection_id/name, severity, _time, src_ip, dest_host, user, event_count=3, first_seen, last_seen and MITRE ID/name.

DET-09 sorts by _time then failure flag (success before failure at equal times) and counts prior events only (current=f) in rolling 10m for the same key. It requires ≥3 earlier failed passwords and zero earlier accepted events in that window; first_seen must be earlier than the current success. Expect the common fields plus failures_before_success=3, event_count=4 for the clean positive, auth_method=password, correlation_type=password_success_after_password_failures and severity=high. Accepted publickey with the same prerequisites yields medium and correlation_type=publickey_success_after_password_failures.

## 13. Scheduled alert verification

Use the [scheduler procedure](README.md#scheduled-alert-verification) for DET-08 and DET-09 separately. Proposed DET-08: every minute, earliest=-6m/latest=-1m, newest completed threshold minute, suppress 5m by host/source/user. Proposed DET-09: every minute, earliest=-12m/latest=-1m, newest completed success minute, suppress 10m by host/source/user/auth_method. Compare severity in the successful scheduled row with the separately configured alert severity.

## 14. Positive test

Obtain exactly three failed password lines inside five minutes and one accepted password line within ten minutes of the first failure with distinct event times. Confirm DET-08 at the third failure and DET-09 at the first acceptance. Capture both scheduled occurrences.

**Kali / Bash (optional variant in a separate clean window).** If a verified key for the same lab identity already exists, run the same three controlled failures and then use this command in place of the password success. Enter the existing authorized private-key file path, not its contents. Expect Accepted publickey and a medium DET-09 result; if no key is approved or available, do not provision one for this variant.

~~~bash
read -r -p 'Path to the existing authorized lab identity file: ' key_path
ssh -4 -T -p "$ssh_port" -o StrictHostKeyChecking=yes -o ControlMaster=no -o ControlPath=none \
  -o ClearAllForwardings=yes -o PreferredAuthentications=publickey -o IdentitiesOnly=yes \
  -i "$key_path" -l "$lab_user" 10.10.10.2 true
~~~

## 15. Negative test

In one clean window, perform two failed passwords and no success. Expect two raw failures and no DET-08 or DET-09. In a separate clean window, perform one password success with no prior ten-minute failures. Expect one raw acceptance, no DET-09.

## 16. Boundary test

DET-08: one failure, wait more than five minutes, then two more together. Include all three in the picker and verify no threshold crossing. DET-09: three failures within five minutes (DET-08 may match), wait more than ten minutes after the last failure, then perform the success. Include the earlier failures in the picker and expect no DET-09 row. Respect policy headroom and wait for any required counter reset between cases. Do not estimate the edge by command time alone; compare event timestamps.

## 17. Evidence collection checklist

Save real evidence under **test-results/evidence/S06/**: **test-log.md**, **raw-event.json**, **detection-result.csv**, **triggered-alert.png**, **positive-test.csv**, **negative-test.csv**, and **boundary-test.csv**. Follow the [evidence checklist](README.md#evidence-collection-and-validation-checklist) for timestamps/time zone, observed source and target, test identity, search bounds, SPL revision, result counts, SID and evidence handling. Keep sanitized messages, observed case-sensitive identity and source, the accepted method, earlier success baseline, elapsed times and the separate scheduled trigger records.

## 18. PASS/FAIL/BLOCKED criteria

Score each rule separately. PASS: expected manual cases, positive scheduled trigger and no open test session. FAIL: observed events or eligible dispatcher/alert behavior contradict expectations. BLOCKED: service, safe attempt allowance, necessary message shape or trigger evidence is unavailable. Unrun is UNTESTED.

## 19. Troubleshooting

- Missing raw events: check routing, listener, password policy, trusted key, journal/auth.log and index/source forwarding. Transport rejection, PAM-only failure, or keyboard-interactive messages may not satisfy the SPL.
- Raw without a match: compare exact case, host, observed address after NAT, raw phrase and regex, earlier successes and timestamp ordering. A key acceptance is not a password acceptance.
- Manual hit without a trigger: compare actual search bounds, ingestion delay and suppression via the [scheduler procedure](README.md#scheduled-alert-verification).

## 20. Cleanup and rollback

The client runs only true and exits; no forwarding, account, key or policy changes are required. If an interactive test session was inadvertently opened, exit it and verify it closed. Do not alter PAM/ban state, delete the existing account or clear logs.

## 21. Related incident report

[IR-04](../incident-reports/IR-04.md) — future DMZ authentication and network review.
