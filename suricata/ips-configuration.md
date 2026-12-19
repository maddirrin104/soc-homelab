# Configuration B — Inline IPS

## Decide on the supported path

**[OPNSENSE / PROXMOX CONSOLE]** Confirm the current firewall and engine versions, virtual NIC model, interface/bridge/LAGG/VLAN placement, actual driver, network path and console access before switching. Export a fresh configuration backup and record the prior capture mode, interfaces, actions, offload settings, firewall/divert rules and state handling. Predefine a rollback trigger (management loss, broken benign traffic, or excessive latency/packet drops).

- **Netmap:** Only if the installed OPNsense build and virtual NIC/driver work in a console-supervised test. Use the verified parent capture device rather than assuming a VLAN child is suitable. Check hardware checksum offloading, TSO, LRO and VLAN hardware filtering per the installed release and driver instructions; the current OPNsense guide calls for disabling hardware offloads in IPS mode. Return to the documented prior settings on rollback. Do not assume virtio/emulation is compatible or apply an unverified tunable.
- **Divert:** Only if the installed build offers this mode and the existing approved pass policy can be instrumented with a scoped Divert-to action, without changing which traffic the firewall permits. Record the hook as the experimental intervention. Use the appropriate stateful internal-side rule so both directions have a consistent translated tuple; match only the approved interface/flow and listener. Do not add a broad pass rule or apply a manual blind redirect. If policy must change to reach the fixture, establish a new valid baseline before comparing or mark IPS BLOCKED.

## Configure, test and restore

1. Use the installed release's documented mode selector in Intrusion Detection Administration. Start inline with no new Drop rules, check management and the identical benign transaction, and confirm the capture/enforcement interface sees both directions. This is a guard check, not the scored Phase C.
2. In the installed Rules/Policies UI set **only the verified SID under test** to Drop, keeping its revision, test input and route fixed. Recheck effective action and conflicting policies. Perform the playbook's prescribed test with a fresh connection; for Divert, follow the installed release's approved state-handling method without flushing unrelated traffic.
3. Correlate client output, endpoint receipt or no-receipt, pre/post enforcement packet visibility, local EVE alert action/final verdict when available, and Splunk. A timeout or EVE blocked alone does not prove the selected rule stopped a delivery. Run the identical benign request before/after each measured case.
4. Capture comparable CPU, memory, capture-drop and latency snapshots; record traffic rate, offloads, mode and sampling interval. Abort when a predeclared threshold is exceeded or management/benign connectivity degrades.
5. Restore the selected SID to prior action, remove only the test's scoped divert instrumentation if used, restore prior capture mode/interfaces/offload settings and re-check management, firewall behavior and benign traffic. If access is lost, use the Proxmox console and restore the saved configuration using the supported recovery workflow. Never switch an entire ET feed to Drop.

References: [OPNsense IPS](https://docs.opnsense.org/manual/ips.html), [firewall and Divert](https://docs.opnsense.org/manual/firewall.html), [network and Netmap troubleshooting](https://docs.opnsense.org/troubleshooting/network.html).
