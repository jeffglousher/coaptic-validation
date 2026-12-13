# Current two-client Block2 comparison

Coaptic dc685f9 (6b539f1 changes PLAN.md only) and the plgd 3.9.2 server. Same five roles, original C, coap-rs and Python programs. No pooling or attribution across campaigns.

Retain original timing and tick guards. Require all six scheduled windows per compared arm and identical Coaptic repeat, and signed cycle agreement for a diagnostic CPU direction. Report every direction as unresolved if schedule, provenance, completion or controls fail.

[Coaptic build](blocks-current/build.json) and [Go build](go-loss-392.json). Full-window and partial-prefix counts are separate.

Validation 143dc56b5b249ff0a441587b4e9943bd3c14fa9e, Coaptic dc685f9fc20fe25f3bfd3fce3a3eeda2cd738bc5. Repeat is the identical Coaptic executable. See the [inputs](blocks-current/plan.json) and [sealed window index](blocks-current/finish.json).

Windows loopback IPv4, two clients, UDP, unprotected CON, one outstanding per socket. Six position and predecessor balanced rotations. Fresh process, 1 s idle, 8 warm pairs then 1524 pairs at 127 Hz. 1 KiB body, 64 B blocks. Both replies verified before next block. No skipped releases. MID 1+32*group+16*lane+block, token MID XOR a5a5. Each window starts at group zero including warm-up.

Scheduled completion includes dispatch and verification. Service starts at first send. Jitter is scheduled p99 minus p50, nearest ranks. One useful unit per complete download. Piggybacked 2.05 from the named endpoint with exact ACK, token, option semantics and bytes. Flag verification at or after the next scheduled release. Stop the window on error or 200 ms service timeout. Retain its prefix separately.

Diagnostic only. Existing executable and adapter costs. Storage and service guarantees differ. No client library, blockwise memory parity, protected, or CPU qualification. Private and peak working-set counts overlap. The driver includes Python wire verification.

## Timing under scheduled load

Counts sum complete windows only. Any partial prefix is listed separately. Triples show median [minimum, maximum] across windows. Scheduled time includes queueing and verification. Service starts with the first send.

| Server | Complete / 6 | Verified | Prefix | Late | ≥200 ms | Useful/s | Scheduled p99 ms | Service p99 ms | Jitter ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| coaptic dc685f9 | 6 | 18288 | 0 | 2 | 0 | 253.996 [253.992, 253.999] | 2.797 [2.601, 3.993] | 2.342 [2.146, 3.493] | 0.722 [0.646, 1.487] |
| libcoap 4.3.5 | 6 | 18288 | 0 | 0 | 0 | 253.995 [253.987, 253.998] | 2.858 [2.733, 3.601] | 2.394 [2.329, 3.226] | 0.757 [0.687, 0.999] |
| go-coap 3.9.2 | 6 | 18288 | 0 | 3144 | 3042 | 253.992 [237.498, 253.998] | 6.141 [4.537, 5735.231] | 5.425 [4.126, 77.464] | 2.428 [0.976, 2842.176] |
| coap-rs 0.29.0 | 6 | 18288 | 0 | 0 | 0 | 253.991 [253.987, 253.994] | 3.113 [3.002, 3.832] | 2.651 [2.595, 3.427] | 0.694 [0.591, 0.896] |
| aiocoap 0.4.16 | 4 | 12192 | 4124 | 12192 | 11360 | 200.406 [179.260, 209.929] | 3185.859 [2508.643, 4990.867] | 16.820 [14.068, 18.398] | 1635.845 [1308.882, 2196.107] |
| repeat dc685f9 | 6 | 18288 | 0 | 0 | 0 | 253.991 [253.986, 253.996] | 2.795 [2.655, 3.140] | 2.364 [2.215, 2.729] | 0.726 [0.617, 0.914] |

## Process CPU per verified download

Predeclared requirements. Six complete windows per arm. Require socket ownership, 20 active process ticks each on driver and server, and report all late completions. No idle subtraction. Require all paired differences outside the maximum absolute same-binary difference and on the same side of zero for a resolved CPU direction. A window outside 1% of planned duration, >=1% late starts or any scheduled delay of 200 ms suppresses direction.

The direction refers to Coaptic server CPU relative to this row. Paired differences subtract the row from Coaptic in each round. Positive means more Coaptic CPU. Intervals are observed ranges. Cycle counts stay in cycles. A separated difference in this configuration cannot establish feature parity.

| Server | Both ≥20 ticks | Server µs | Driver µs | Paired Δ µs | Paired Δ % | Paired Δ cycles % | Direction |
|---|---:|---:|---:|---:|---:|---:|---|
| coaptic dc685f9 | 6 | 351.152 [307.579, 451.115] | 899.668 [850.968, 1138.041] | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] | control |
| libcoap 4.3.5 | 6 | 410.105 [322.958, 492.126] | 938.115 [881.726, 1122.662] | -48.700 [-82.021, 0.000] | -11.283 [-21.053, 0.000] | -6.095 [-15.702, 5.466] | unresolved |
| go-coap 3.9.2 | 6 | 1904.425 [1778.830, 2081.283] | 1086.778 [979.126, 1199.557] | -1573.778 [-1701.936, -1399.483] | -81.976 [-83.827, -78.325] | -81.455 [-83.321, -78.756] | unresolved |
| coap-rs 0.29.0 | 6 | 712.557 [661.294, 768.947] | 950.931 [907.357, 1189.304] | -361.405 [-440.863, -240.937] | -50.643 [-58.904, -34.815] | -46.523 [-53.610, -30.082] | lower |
| aiocoap 0.4.16 | 4 | 4682.886 [4480.397, 5213.460] | 1184.178 [1148.294, 1235.441] | -4347.113 [-4905.881, -4101.050] | -92.826 [-94.100, -91.533] | -92.587 [-93.836, -91.908] | unresolved |
| repeat dc685f9 | 6 | 356.279 [312.705, 507.505] | 868.910 [753.568, 1066.273] | 2.563 [-153.789, 92.274] | 1.390 [-30.303, 25.714] | -0.248 [-5.311, 32.610] | control |

## Every scheduled window

Each pair shows server / driver. Idle counts cover the recorded idle interval. End private bytes and peak process working sets include runtime overhead. Both overlap. The linked traces retain the exact ordered ACKs. gzip of records >BQQH (lane, send ns, verified ns, ACK length), then exact ACK. Warm times relative to warm start, timed relative to first scheduled release.

| Round | Stack | Work | s | Late | Late starts | p99 ms | Residual p99 ms | Active ticks | Idle ticks | End private KiB | Peak KiB | Schedule maintained | Evidence |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| 1 | coaptic | 3048 | 12.0001 | 0 | 0 | 2.601 | 0.742 | 74 / 166 | 0 / 0 | 852 / 128672 | 4956 / 202244 | True | [counters](blocks-current/00.json) · [wire](blocks-current/00.bin.gz) |
| 1 | libcoap | 3048 | 12.0003 | 0 | 0 | 2.733 | 0.776 | 81 / 172 | 0 / 0 | 916 / 129936 | 5356 / 202244 | True | [counters](blocks-current/01.json) · [wire](blocks-current/01.bin.gz) |
| 1 | repeat | 3048 | 12.0003 | 0 | 0 | 2.655 | 0.775 | 63 / 147 | 0 / 0 | 856 / 129924 | 4960 / 202244 | True | [counters](blocks-current/02.json) · [wire](blocks-current/02.bin.gz) |
| 1 | go-coap | 3048 | 12.0001 | 0 | 0 | 4.537 | 0.771 | 347 / 201 | 0 / 0 | 84672 / 129740 | 45892 / 202244 | True | [counters](blocks-current/03.json) · [wire](blocks-current/03.bin.gz) |
| 1 | aiocoap | 3048 | 14.5192 | 3048 | 3034 | 2508.643 | 0.015 | 874 / 229 | 0 / 0 | 208392 / 129848 | 216896 / 202244 | False | [counters](blocks-current/04.json) · [wire](blocks-current/04.bin.gz) |
| 1 | coap-rs | 3048 | 12.0004 | 0 | 0 | 3.091 | 0.767 | 137 / 179 | 0 / 0 | 1044 / 129624 | 5248 / 202244 | True | [counters](blocks-current/05.json) · [wire](blocks-current/05.bin.gz) |
| 2 | libcoap | 3048 | 12.0002 | 0 | 0 | 2.881 | 0.760 | 79 / 183 | 0 / 0 | 912 / 128632 | 5352 / 202244 | True | [counters](blocks-current/06.json) · [wire](blocks-current/06.bin.gz) |
| 2 | go-coap | 3048 | 12.0004 | 0 | 0 | 4.736 | 0.770 | 400 / 216 | 0 / 0 | 84356 / 130524 | 45252 / 202244 | True | [counters](blocks-current/07.json) · [wire](blocks-current/07.bin.gz) |
| 2 | coaptic | 3048 | 12.0000 | 0 | 0 | 2.705 | 0.774 | 68 / 168 | 0 / 0 | 852 / 129588 | 4956 / 202244 | True | [counters](blocks-current/08.json) · [wire](blocks-current/08.bin.gz) |
| 2 | coap-rs | 3048 | 12.0006 | 0 | 0 | 3.007 | 0.792 | 129 / 184 | 0 / 0 | 1056 / 129532 | 5256 / 202244 | True | [counters](blocks-current/09.json) · [wire](blocks-current/09.bin.gz) |
| 2 | repeat | 3048 | 12.0007 | 0 | 0 | 2.671 | 0.779 | 61 / 150 | 0 / 0 | 856 / 129720 | 4956 / 202244 | True | [counters](blocks-current/10.json) · [wire](blocks-current/10.bin.gz) |
| 2 | aiocoap | 3048 | 15.1176 | 3048 | 3036 | 3090.054 | 0.015 | 904 / 241 | 0 / 0 | 208244 / 129508 | 216908 / 202244 | False | [counters](blocks-current/11.json) · [wire](blocks-current/11.bin.gz) |
| 3 | go-coap | 3048 | 12.0007 | 0 | 0 | 4.776 | 0.770 | 371 / 209 | 0 / 0 | 84512 / 129724 | 45376 / 202244 | True | [counters](blocks-current/12.json) · [wire](blocks-current/12.bin.gz) |
| 3 | coap-rs | 3048 | 12.0003 | 0 | 0 | 3.002 | 0.761 | 146 / 177 | 0 / 0 | 1056 / 129524 | 5256 / 202244 | True | [counters](blocks-current/13.json) · [wire](blocks-current/13.bin.gz) |
| 3 | libcoap | 3048 | 12.0001 | 0 | 0 | 2.830 | 0.764 | 76 / 183 | 0 / 0 | 920 / 128548 | 5352 / 202244 | True | [counters](blocks-current/14.json) · [wire](blocks-current/14.bin.gz) |
| 3 | aiocoap | 3048 | 17.0032 | 3048 | 3042 | 4990.867 | 0.015 | 1017 / 233 | 0 / 0 | 209200 / 130436 | 216960 / 202244 | False | [counters](blocks-current/15.json) · [wire](blocks-current/15.bin.gz) |
| 3 | coaptic | 3048 | 12.0003 | 0 | 0 | 2.776 | 0.780 | 60 / 173 | 0 / 0 | 848 / 129492 | 4948 / 202244 | True | [counters](blocks-current/16.json) · [wire](blocks-current/16.bin.gz) |
| 3 | repeat | 3048 | 12.0004 | 0 | 0 | 2.715 | 0.769 | 70 / 178 | 0 / 0 | 852 / 129532 | 4956 / 202244 | True | [counters](blocks-current/17.json) · [wire](blocks-current/17.bin.gz) |
| 4 | coap-rs | 3048 | 12.0005 | 0 | 0 | 3.167 | 0.753 | 135 / 189 | 0 / 0 | 1060 / 129720 | 5264 / 202244 | True | [counters](blocks-current/18.json) · [wire](blocks-current/18.bin.gz) |
| 4 | aiocoap | 2060 prefix | ValueError service timeout | — | — | — | — | — | — | — | — | — | [counters](blocks-current/19.json) · [wire](blocks-current/19.bin.gz) |
| 4 | go-coap | 3048 | 12.8338 | 3048 | 3046 | 5735.231 | 0.017 | 406 / 215 | 0 / 0 | 83772 / 129508 | 44932 / 202244 | False | [counters](blocks-current/20.json) · [wire](blocks-current/20.bin.gz) |
| 4 | repeat | 3048 | 12.0002 | 0 | 0 | 2.979 | 0.760 | 70 / 165 | 0 / 0 | 856 / 129536 | 4956 / 202244 | True | [counters](blocks-current/21.json) · [wire](blocks-current/21.bin.gz) |
| 4 | libcoap | 3048 | 12.0005 | 0 | 0 | 3.601 | 0.658 | 96 / 219 | 0 / 0 | 872 / 130416 | 5324 / 202244 | True | [counters](blocks-current/22.json) · [wire](blocks-current/22.bin.gz) |
| 4 | coaptic | 3048 | 12.0004 | 0 | 0 | 3.668 | 0.775 | 88 / 222 | 0 / 0 | 820 / 129040 | 4932 / 202244 | True | [counters](blocks-current/23.json) · [wire](blocks-current/23.bin.gz) |
| 5 | aiocoap | 2064 prefix | ValueError service timeout | — | — | — | — | — | — | — | — | — | [counters](blocks-current/24.json) · [wire](blocks-current/24.bin.gz) |
| 5 | repeat | 3048 | 12.0005 | 0 | 0 | 3.140 | 0.732 | 99 / 208 | 0 / 0 | 852 / 130032 | 4952 / 202244 | True | [counters](blocks-current/25.json) · [wire](blocks-current/25.bin.gz) |
| 5 | coap-rs | 3048 | 12.0003 | 0 | 0 | 3.832 | 0.614 | 150 / 232 | 0 / 0 | 1068 / 130764 | 5260 / 202244 | True | [counters](blocks-current/26.json) · [wire](blocks-current/26.bin.gz) |
| 5 | coaptic | 3048 | 12.0003 | 2 | 0 | 3.993 | 1.064 | 69 / 200 | 0 / 0 | 812 / 130032 | 4932 / 202244 | True | [counters](blocks-current/27.json) · [wire](blocks-current/27.bin.gz) |
| 5 | go-coap | 3048 | 12.0001 | 28 | 0 | 7.505 | 0.760 | 372 / 234 | 0 / 0 | 84232 / 130672 | 45096 / 202244 | True | [counters](blocks-current/28.json) · [wire](blocks-current/28.bin.gz) |
| 5 | libcoap | 3048 | 12.0002 | 0 | 0 | 3.037 | 0.773 | 85 / 196 | 0 / 0 | 924 / 129520 | 5356 / 202244 | True | [counters](blocks-current/29.json) · [wire](blocks-current/29.bin.gz) |
| 6 | repeat | 3048 | 12.0006 | 0 | 0 | 2.875 | 0.766 | 69 / 174 | 0 / 0 | 856 / 129704 | 4960 / 202244 | True | [counters](blocks-current/30.json) · [wire](blocks-current/30.bin.gz) |
| 6 | coaptic | 3048 | 12.0000 | 0 | 0 | 2.818 | 0.773 | 63 / 178 | 0 / 0 | 860 / 129744 | 4960 / 202244 | True | [counters](blocks-current/31.json) · [wire](blocks-current/31.bin.gz) |
| 6 | aiocoap | 3048 | 15.3018 | 3048 | 3032 | 3281.664 | 0.015 | 923 / 224 | 0 / 0 | 208652 / 129508 | 216800 / 202244 | False | [counters](blocks-current/32.json) · [wire](blocks-current/32.bin.gz) |
| 6 | libcoap | 3048 | 12.0006 | 0 | 0 | 2.835 | 0.761 | 63 / 179 | 0 / 0 | 928 / 128552 | 5356 / 202244 | True | [counters](blocks-current/33.json) · [wire](blocks-current/33.bin.gz) |
| 6 | coap-rs | 3048 | 12.0004 | 0 | 0 | 3.135 | 0.788 | 141 / 187 | 0 / 0 | 1040 / 130440 | 5252 / 202244 | True | [counters](blocks-current/34.json) · [wire](blocks-current/34.bin.gz) |
| 6 | go-coap | 3048 | 12.0003 | 68 | 30 | 15.490 | 0.771 | 360 / 191 | 0 / 0 | 84676 / 129748 | 45480 / 202244 | True | [counters](blocks-current/35.json) · [wire](blocks-current/35.bin.gz) |

## Interrupted windows

The driver reports the stop reason. Only verified downloads count. Delays start at scheduled release and include queueing. No final process snapshot exists for a prefix. Unverified work includes releases the driver may never have sent.

| Server | Round | Stop | Verified prefix | Late in prefix | At least 200 ms | Unverified of 3,048 | Last observed ACK (s) |
|---|---:|---|---:|---:|---:|---:|---:|
| [aiocoap](blocks-current/19.bin.gz) | 4 | ValueError service timeout | 2060 | 2060 | 1968 | 988 | 14.4469 |
| [aiocoap](blocks-current/24.bin.gz) | 5 | ValueError service timeout | 2064 | 2064 | 1996 | 984 | 14.2845 |
