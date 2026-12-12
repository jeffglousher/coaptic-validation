# Private device evidence review

Publication is on hold. This branch contains raw pseudonymous LAN evidence.
Do not push its history, full matrix, capture files, archives or diagnostic
logs. A later deletion commit would leave earlier versions reachable. The
operator decides what can leave the private workspace after independent
review of the exact proposed content and its history.

## Current scope

The two Windows PC to ESP32 trials are local Ethernet. They cover a
physical server and two host clients. The relay adds a local software hop.
Cloud, routed links, inbound initiation from a constrained client and
BLE application throughput remain unmeasured. No inference about location,
direction, radio quality or the cause of changes in latency is justified.

The first trial already exists on the draft. The second is local. Review
found no direct device addresses, credentials, personal paths or absolute
timestamps in these two stored sections. The shared run identifier also
appears inside wire bytes. It links trials. Image digests and partition sizes
can identify a firmware build. Relative samples reveal service and reboot
behavior and can correlate other devices. Treat all of these as sensitive.
Review already-visible material with the owner before any history changes.

## Local procedure

1. Keep raw capture and restoration records access restricted. Never copy
   firmware, native API or OTA secrets, identity, NVS, discovery logs,
   Bluetooth advertisements or endpoint configuration into an export.
   Capture only the named synthetic CoAP fixture. Use distinct random
   session identifiers in future trials and bind each to its own receipt.
2. Install the pinned requirements-replay.txt and run the local audit. Run
   `python -B review_lan.py evidence/windows-20261211/results.json`
   locally for a minimal review candidate. Canonical parsed digests of both LAN
   sections must match before wire replay. Duplicate keys anywhere or extra
   fields within either section stop this path. Other sections are ignored.
   Only fixed labels, work counts and rounded management medians may leave
   the function. Its output alone cannot substantiate a public PASS.
3. Have a separate reviewer check intended audience, release scope, payload
   and timing linkability, credential handling, failure diagnostics and
   firmware exposure. Record findings, corrective actions, fresh checks and
   residual risks. Check the proposed output independently of its generator.
4. Prepare any eventual public change from reviewed public history. Inspect
   every reachable change, including binary objects and generated reports.
   Bind review to the exact proposed commit and artifact digest. Require
   explicit operator release of that revision. Review and approval are open.
   This tool neither grants permission nor enforces repository access.

## Next no-cost network test

Use the existing PC on a separate authorized private subnet when one is
available. Keep device management on its existing path. Record direction,
actual interfaces, address family, MTU, routing and NAT in a private receipt.
Use a fixed low-rate unprotected synthetic read only on the controlled LAN.
On a routed path use an established protected session or a private tunnel
and name the added layer. Repeat with both endpoint roles where supported.
Check the same local fixture first and after the routed attempt. Record
application completions, deadline misses, UDP loss and recovery separately
from management latency and scanner continuity. An attempted timeout is a
failed reachability check. An absent second subnet is NOT TESTED.

A local router simulation can test impairment schedules but cannot certify
routing on installed equipment. Keep any later off-site VM as an independent
topology. Do not open the home network to inbound public traffic. Avoid paid
upgrades, metered resources and automatic fallback from free capacity.
