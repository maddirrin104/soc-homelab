# Suricata IDS/IPS validation

This is a planned experiment, not a deployed configuration or a record of protection. Start with [readiness](../docs/idps-readiness.md), [ET Open inventory](enabled-rulesets.md), [passive IDS](ids-configuration.md), [inline IPS](ips-configuration.md), and [rule policies](rule-policies.md). Use the [evaluation method](../docs/idps-evaluation.md) and [limitations](../docs/idps-limitations.md) when writing findings.

- [Local rules](local.rules): five proposed, synthetic-only Alert rules. Check SID ownership and the effective input tuple before any import. The existing S08 SID 1000001 is separate and untouched.
- [Alert inspection](spl/alert-inspection.spl), [IDS/IPS comparison](spl/ids-ips-comparison.spl), [signature coverage](spl/signature-coverage.spl) and [flow investigation](spl/flow-investigation.spl) are manual SPL, not saved alerts. The repository DET-11/12 base index is idps. Confirm the live index; no existing searches are modified. Use one JSON object per Splunk event; where syslog wraps JSON, verify the sourcetype extracts it before relying on spath.
- Run queries with a bounded absolute case time picker; replace angle-bracket placeholders with confirmed values. Mode comes from the run log, not EVE. For the comparison SPL, substitute observed epoch windows for all three phases and ensure they do not overlap. Do not index author-written evidence templates as events.

## Export observed evidence

In **[OPNSENSE]**, export or retrieve the approved *observed* local EVE records for the exact phase window, filtering tuple in the capture/alert view as available. In **[SPLUNK — SEARCH UI]**, make the saved run-window and search text part of the run log, then use **Export > CSV** on the manual search's real result rows. Store them in the phase directory after redaction. Do not write over original sources.

**[KALI — BASH], analysis workspace.** Given an approved phase-bounded JSON-lines EVE export, make a minimized copy for evidence. Retain exact timestamps, tuple and action; do not include raw payload, packet bodies or credentials. Verify the results against the source and review any remaining sensitive fields before moving into the evidence folder. An empty output array does not establish no detection: check the input completeness and actual SID first.

~~~bash
read -r -p 'Phase-bounded local EVE JSON-lines export: ' eve
read -r -p 'Verified SID: ' sid
read -r -p 'Observed source IP (at sensor): ' observed_src
read -r -p 'Observed destination IP (at sensor): ' observed_dst
if test -f "$eve"; then
  copy=$(mktemp)
  if jq -s --arg sid "$sid" --arg src "$observed_src" --arg dst "$observed_dst" \
    '[.[] | select(.event_type=="alert" and (.alert.signature_id|tostring)==$sid and .src_ip==$src and .dest_ip==$dst) | {timestamp,in_iface,flow_id,src_ip,src_port,dest_ip,dest_port,app_proto,alert:{signature_id:.alert.signature_id,signature:.alert.signature,rev:.alert.rev,severity:.alert.severity,action:.alert.action},verdict_action:.verdict.action}]' "$eve" > "$copy"; then
    printf 'Minimized EVE copy for review: %s\n' "$copy"
  fi
fi
~~~

## Offline signature evaluation

Use an already authorized, sanitized capture with known provenance in a disconnected analysis VM. Do not replay traffic onto an interface or extract and resend requests. Use a disposable config with EVE enabled and capture deletion disabled. A capture match can show signature recognition at the stated engine/revision; it cannot show live enforcement or endpoint impact.

**[KALI — BASH], offline analysis VM only.** Approved dependencies are Suricata and jq; install from the trusted package source before disconnecting, if not already present. Record engine version and file hashes, verify configuration, and read a local capture without sending packets. Use the authorized copied rules for the case, not the live firewall's configuration. The command prints alert metadata only. Retain the output directory or remove it separately after exporting needed evidence.

~~~bash
read -r -p 'Local sanitized capture path: ' capture
read -r -p 'Offline Suricata YAML path: ' yaml
read -r -p 'Copied selected rule file path: ' rules
if test -f "$capture" && test -f "$yaml" && test -f "$rules"; then
  output=$(mktemp -d)
  suricata -V
  sha256sum -- "$capture" "$yaml" "$rules"
  if suricata -T -c "$yaml" -S "$rules" -l "$output" &&
     suricata -r "$capture" -c "$yaml" -S "$rules" -l "$output"; then
    jq -c 'select(.event_type=="alert") | {timestamp,pcap_cnt,flow_id,app_proto,alert:{signature_id:.alert.signature_id,rev:.alert.rev,signature:.alert.signature,action:.alert.action}}' "$output/eve.json"
  fi
  printf 'Offline output directory: %s\n' "$output"
fi
~~~

Official references: [OPNsense Intrusion Prevention](https://docs.opnsense.org/manual/ips.html), [Suricata CLI](https://docs.suricata.io/en/latest/command-line-options.html), [EVE format](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html), and [ET rule categories](https://community.emergingthreats.net/t/suricata-5-6-7-rule-categories/94). Use the manual for the installed versions.
