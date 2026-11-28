# Home Assistant Linux benchmark

This local Home Assistant app runs the Coaptic and libcoap servers on native amd64 Linux. Both use the same verified Coaptic client on container loopback and serve one outstanding confirmable read at a time. Windows and ESP32 remain separate targets.

## Install and run

From a coaptic-validation checkout, assemble the app in a new directory. Pass the Coaptic checkout whose commit you want to measure. Packaging reads committed files from both repositories and records their revisions and archive hashes.

```sh
python tools/benchmark/home_assistant/prepare.py --core /path/to/coaptic --output /tmp/coaptic_benchmark
```

Copy that directory into the Supervisor local app directory as `/addons/coaptic_benchmark`. Reload the app store, install **Coaptic Linux benchmark** from Local apps, then select **Start**. The first installation compiles and tests the native Rust server and builds pinned libcoap with mbedTLS on the host. Building requires Internet access. The timed workload uses loopback. The app runs on demand, exits after the comparison and exposes no ports.

For an existing installation, package the new revisions, replace this app's build context and use **Rebuild**. Record or export any run you want to keep before starting another.

## What one run measures

- Eight independent wire checks cover each peer, security mode and body size. Each block requires a GET, an empty ACK, a separate confirmable content response and the client's response ACK. The driver checks response identity, payload, block order and wire counts. Established OSCORE uses fresh process-lifetime test keys for each cell. Bootstrap and warmup finish before timing.
- The timed matrix uses both 64-byte and 4,096-byte bodies, unprotected and OSCORE. One 4,096-byte read verifies the full representation in four blocks. Each pair runs both servers. Odd pairs start with Coaptic and even pairs with libcoap. Choose 1–6 pairs and 256–7,168 reads per timed row. The defaults are two pairs and 4,096 reads per row.
- **800** is the offered rate in reads/s. Compare CPU and latency there. **Capacity** starts the next read immediately after completion. Higher verified reads/s wins within a matched case. One outstanding read measures serial request capacity.
- **Server CPU** and **client CPU** are Linux-accounted user plus system microseconds per verified read. The client uses the same spin policy for both servers. **p50/p95 latency** measures the read itself and excludes pacing. **RSS** is each process's resident memory at the end of the timed window. Shared pages can appear in both values. Linux CPU counters advance in clock ticks. Small differences and short runs can fall within that resolution.

Coaptic uses the shipped Tokio adapter, one current-thread runtime, one route, 4 RX and 4 TX datagrams, 8 duplicate rows, 4 Observe rows and 1 RX / 2 TX body slots. libcoap uses its application-managed Block2 handler in unprotected mode and its native OSCORE blockwise implementation for protected reads. The fixtures match wire behavior and service concurrency. Their allocation strategies differ.

The **Log** tab shows one line per timed window. The app's configuration folder, `/addon_configs/local_coaptic_benchmark/` on the host, contains `attempt.json` with the latest run status and `latest.json` with the last complete run. The receipt includes raw per-read latencies, wire checks, resource snapshots, executable hashes, compiler versions and source revisions. Completion replaces the previous receipt atomically. If the app is stopped during a run, `attempt.json` can still say `running`. Check Supervisor state and the receipt timestamp.
