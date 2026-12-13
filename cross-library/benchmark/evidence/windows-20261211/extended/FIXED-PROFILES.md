# Current fixed-profile development suite

Coaptic 6b539f1e973ce1141f57dea1e4b5731778fffbca, validation 21f66d6f79107f8e2ab407b45bc4c955bdc2261f. [Projected run and build receipt](fixed-profiles-21f66d6.json).

Real loopback GET/CON with a Coaptic client. Four warmups and 32 measured completions per cell. One sample per configuration. The client spins and uses startup-allocated pools for all server profiles. Volatile established OSCORE. The separate reliability and Observe proofs use synchronous servers only. No peer ranking, CPU, tail, sustained or device qualification.

App includes its adapter, scratch and inline pools. Add only requested pool heap for the App subtotal. The borrowing async future and representation heap are separate. Client App, requested pools, verification and timing buffers are distinct. No allocator overhead, full stack, runtime, kernel or peak estimate.

Preparation 151.503 s, including 150.451 s to build. The prepared suite ran in 23.948 s. The CPU columns are raw 15.625 ms process ticks during the ready-to-report window. Fewer than 20 ticks is unresolved. No per-operation CPU grade.

The original runner recorded all nine reliability phases and two synchronous Observe lifecycles before timing. The six supporting core probes use one synchronous client. The other 26 rows have no equivalent core probe. Core timings and Observe are outside the socket measurements.

| Profile | Bytes | Security | Execution | Peak calls | Verified | Sent / received | Median µs | Max µs | Client / server ticks | Core probe |
|---|---:|---|---|---:|---:|---|---:|---:|---|---|
| [small-device](fixed-profiles-21f66d6.json#/cells/0) | 32 | unprotected | coaptic-mio | 1 | 32 | 32 / 32 | 28.55 | 58.10 | 0 / 0 | passed |
| [small-device](fixed-profiles-21f66d6.json#/cells/1) | 32 | unprotected | coaptic-async | 1 | 32 | 32 / 32 | 16.30 | 62.10 | 0 / 0 | unsupported |
| [small-device](fixed-profiles-21f66d6.json#/cells/2) | 32 | oscore | coaptic-mio | 1 | 32 | 32 / 32 | 33.40 | 67.50 | 0 / 0 | passed |
| [small-device](fixed-profiles-21f66d6.json#/cells/3) | 32 | oscore | coaptic-async | 1 | 32 | 32 / 32 | 38.85 | 79.70 | 0 / 0 | unsupported |
| [small-blockwise](fixed-profiles-21f66d6.json#/cells/4) | 4096 | unprotected | coaptic-mio | 1 | 32 | 128 / 128 | 106.25 | 173.20 | 1 / 1 | unsupported |
| [small-blockwise](fixed-profiles-21f66d6.json#/cells/5) | 4096 | unprotected | coaptic-async | 1 | 32 | 128 / 128 | 68.00 | 200.00 | 0 / 0 | unsupported |
| [small-blockwise](fixed-profiles-21f66d6.json#/cells/6) | 4096 | oscore | coaptic-mio | 1 | 32 | 128 / 128 | 145.20 | 230.90 | 0 / 0 | unsupported |
| [small-blockwise](fixed-profiles-21f66d6.json#/cells/7) | 4096 | oscore | coaptic-async | 1 | 32 | 128 / 128 | 122.00 | 195.50 | 0 / 0 | unsupported |
| [small-observe](fixed-profiles-21f66d6.json#/cells/8) | 4096 | unprotected | coaptic-mio | 1 | 32 | 128 / 128 | 116.55 | 181.40 | 0 / 0 | unsupported |
| [small-observe](fixed-profiles-21f66d6.json#/cells/9) | 4096 | unprotected | coaptic-async | 1 | 32 | 128 / 128 | 65.65 | 173.70 | 0 / 0 | unsupported |
| [small-observe](fixed-profiles-21f66d6.json#/cells/10) | 4096 | oscore | coaptic-mio | 1 | 32 | 128 / 128 | 141.80 | 227.60 | 0 / 0 | unsupported |
| [small-observe](fixed-profiles-21f66d6.json#/cells/11) | 4096 | oscore | coaptic-async | 1 | 32 | 128 / 128 | 114.55 | 220.20 | 0 / 0 | unsupported |
| [device-fixed](fixed-profiles-21f66d6.json#/cells/12) | 4096 | unprotected | coaptic-mio | 2 | 32 | 128 / 128 | 87.25 | 161.90 | 0 / 0 | unsupported |
| [device-fixed](fixed-profiles-21f66d6.json#/cells/13) | 4096 | unprotected | coaptic-async | 2 | 32 | 128 / 128 | 125.70 | 183.20 | 0 / 0 | unsupported |
| [device-fixed](fixed-profiles-21f66d6.json#/cells/14) | 4096 | oscore | coaptic-mio | 2 | 32 | 128 / 128 | 142.20 | 204.70 | 0 / 0 | unsupported |
| [device-fixed](fixed-profiles-21f66d6.json#/cells/15) | 4096 | oscore | coaptic-async | 2 | 32 | 128 / 128 | 139.55 | 215.90 | 0 / 0 | unsupported |
| [gateway-fixed](fixed-profiles-21f66d6.json#/cells/16) | 8192 | unprotected | coaptic-mio | 2 | 32 | 256 / 256 | 179.40 | 248.90 | 0 / 0 | unsupported |
| [gateway-fixed](fixed-profiles-21f66d6.json#/cells/17) | 8192 | unprotected | coaptic-async | 2 | 32 | 256 / 256 | 141.55 | 260.20 | 0 / 0 | unsupported |
| [gateway-fixed](fixed-profiles-21f66d6.json#/cells/18) | 8192 | oscore | coaptic-mio | 2 | 32 | 256 / 256 | 225.60 | 259.70 | 0 / 0 | unsupported |
| [gateway-fixed](fixed-profiles-21f66d6.json#/cells/19) | 8192 | oscore | coaptic-async | 2 | 32 | 256 / 256 | 291.50 | 410.60 | 0 / 0 | unsupported |
| [service-datagram](fixed-profiles-21f66d6.json#/cells/20) | 1024 | unprotected | coaptic-mio | 4 | 32 | 32 / 32 | 29.00 | 77.70 | 0 / 0 | unsupported |
| [service-datagram](fixed-profiles-21f66d6.json#/cells/21) | 1024 | unprotected | coaptic-async | 4 | 32 | 32 / 32 | 59.60 | 93.90 | 0 / 0 | unsupported |
| [service-datagram](fixed-profiles-21f66d6.json#/cells/22) | 1024 | oscore | coaptic-mio | 4 | 32 | 32 / 32 | 37.70 | 97.90 | 0 / 0 | unsupported |
| [service-datagram](fixed-profiles-21f66d6.json#/cells/23) | 1024 | oscore | coaptic-async | 4 | 32 | 32 / 32 | 62.85 | 92.70 | 0 / 0 | unsupported |
| [service-fixed](fixed-profiles-21f66d6.json#/cells/24) | 16384 | unprotected | coaptic-mio | 4 | 32 | 512 / 512 | 708.60 | 731.90 | 0 / 0 | passed |
| [service-fixed](fixed-profiles-21f66d6.json#/cells/25) | 16384 | unprotected | coaptic-async | 4 | 32 | 512 / 512 | 990.85 | 1037.60 | 0 / 0 | unsupported |
| [service-fixed](fixed-profiles-21f66d6.json#/cells/26) | 16384 | oscore | coaptic-mio | 4 | 32 | 512 / 512 | 864.15 | 1085.30 | 1 / 1 | passed |
| [service-fixed](fixed-profiles-21f66d6.json#/cells/27) | 16384 | oscore | coaptic-async | 4 | 32 | 512 / 512 | 841.55 | 1198.00 | 0 / 0 | unsupported |
| [service-allocated](fixed-profiles-21f66d6.json#/cells/28) | 16384 | unprotected | coaptic-mio | 4 | 32 | 512 / 512 | 697.60 | 737.20 | 0 / 0 | passed |
| [service-allocated](fixed-profiles-21f66d6.json#/cells/29) | 16384 | unprotected | coaptic-async | 4 | 32 | 512 / 512 | 617.65 | 846.30 | 0 / 0 | unsupported |
| [service-allocated](fixed-profiles-21f66d6.json#/cells/30) | 16384 | oscore | coaptic-mio | 4 | 32 | 512 / 512 | 801.20 | 1397.70 | 1 / 1 | passed |
| [service-allocated](fixed-profiles-21f66d6.json#/cells/31) | 16384 | oscore | coaptic-async | 4 | 32 | 512 / 512 | 1230.90 | 1249.70 | 0 / 0 | unsupported |

## Server memory in bytes

One row per execution mode. The recorded App, pool and future sizes agree between both security runs. The representation column counts requested heap only.

| Profile | Execution | App inline | Requested pools | App subtotal | Separate future | Representation heap |
|---|---|---:|---:|---:|---:|---:|
| small-device | coaptic-mio | 12824 | 0 | 12824 | — | 0 |
| small-device | coaptic-async | 12848 | 0 | 12848 | 12592 | 0 |
| small-blockwise | coaptic-mio | 26552 | 0 | 26552 | — | 4096 |
| small-blockwise | coaptic-async | 26576 | 0 | 26576 | 11496 | 4096 |
| small-observe | coaptic-mio | 25904 | 0 | 25904 | — | 4096 |
| small-observe | coaptic-async | 25928 | 0 | 25928 | 11496 | 4096 |
| device-fixed | coaptic-mio | 54128 | 0 | 54128 | — | 4096 |
| device-fixed | coaptic-async | 54152 | 0 | 54152 | 11560 | 4096 |
| gateway-fixed | coaptic-mio | 92808 | 0 | 92808 | — | 8192 |
| gateway-fixed | coaptic-async | 92832 | 0 | 92832 | 11752 | 8192 |
| service-datagram | coaptic-mio | 169400 | 0 | 169400 | — | 1024 |
| service-datagram | coaptic-async | 169424 | 0 | 169424 | 13552 | 1024 |
| service-fixed | coaptic-mio | 310184 | 0 | 310184 | — | 16384 |
| service-fixed | coaptic-async | 310208 | 0 | 310208 | 12136 | 16384 |
| service-allocated | coaptic-mio | 30712 | 282000 | 312712 | — | 16384 |
| service-allocated | coaptic-async | 30736 | 282000 | 312736 | 12136 | 16384 |

## Client memory in bytes

The native benchmark client always allocates its pools at startup. Values agree across both server modes and both protection settings. Scratch is nested in the client App. The verification and timing buffers are benchmark costs. No whole-process total is implied.

| Server profile | Client App inline | Requested pools | Verification heap | Timing heap |
|---|---:|---:|---:|---:|
| small-device | 12824 | 21636 | 64 | 768 |
| small-blockwise | 12824 | 24708 | 8192 | 768 |
| small-observe | 12824 | 24708 | 8192 | 768 |
| device-fixed | 13088 | 32787 | 8192 | 768 |
| gateway-fixed | 13088 | 40979 | 16384 | 768 |
| service-datagram | 13088 | 30135 | 2048 | 768 |
| service-fixed | 13088 | 91575 | 32768 | 768 |
| service-allocated | 13088 | 91575 | 32768 | 768 |
