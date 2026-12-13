# Sustained two-client Block2 comparison

Validation ebdf7dd2f913d73da499d6b561018b3a492b2bd1, Coaptic da69b4973f02807067f0b7eb7ea4aca2ad68c89e. Repeat is the identical Coaptic executable. See the [inputs](long-blocks/plan.json) and [sealed window index](long-blocks/finish.json).

Windows loopback IPv4, two clients, UDP, unprotected CON, one outstanding per socket. Six position and predecessor balanced rotations. Fresh process, 1 s idle, 8 warm pairs then 1524 pairs at 127 Hz. 1 KiB body, 64 B blocks. Both replies verified before next block. No skipped releases. MID 1+32*group+16*lane+block, token MID XOR a5a5. Each window starts at group zero including warm-up.

Scheduled completion includes dispatch and verification. Service starts at first send. Jitter is scheduled p99 minus p50, nearest ranks. One useful unit per complete download. Piggybacked 2.05 from the named endpoint with exact ACK, token, option semantics and bytes. Flag verification at or after the next scheduled release. Stop the window on error or 200 ms service timeout. Retain its prefix separately.

Diagnostic only. Existing executable and adapter costs. Storage and service guarantees differ. No client library, blockwise memory parity, protected, or CPU qualification. Private and peak working-set counts overlap. The driver includes Python wire verification.

## Timing under scheduled load

Counts sum complete windows only. Any partial prefix is listed separately. Triples show median [minimum, maximum] across windows. Scheduled time includes queueing and verification. Service starts with the first send.

| Server | Complete / 6 | Verified | Prefix | Late | ≥200 ms | Useful/s | Scheduled p99 ms | Service p99 ms | Jitter ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| coaptic da69b49 | 6 | 18288 | 0 | 0 | 0 | 253.996 [253.993, 253.999] | 2.662 [2.603, 2.725] | 2.155 [2.105, 2.280] | 0.752 [0.709, 0.778] |
| libcoap 4.3.5 | 6 | 18288 | 0 | 0 | 0 | 253.997 [253.991, 253.999] | 2.763 [2.530, 2.919] | 2.286 [2.167, 2.408] | 0.734 [0.562, 0.763] |
| go-coap 3.6.0 | 5 | 15240 | 2000 | 11500 | 9638 | 152.506 [131.359, 157.592] | 7795.275 [7152.306, 10916.067] | 27.182 [21.125, 30.025] | 6931.517 [6527.943, 9906.905] |
| coap-rs 0.29.0 | 6 | 18288 | 0 | 0 | 0 | 253.994 [253.992, 253.999] | 3.085 [3.044, 3.232] | 2.674 [2.639, 2.849] | 0.651 [0.591, 0.757] |
| aiocoap 0.4.16 | 6 | 18288 | 0 | 18288 | 16731 | 207.982 [179.137, 210.751] | 2641.334 [2461.015, 4934.779] | 14.780 [14.647, 16.959] | 1347.272 [1257.521, 3465.247] |
| repeat da69b49 | 6 | 18288 | 0 | 0 | 0 | 253.993 [253.985, 253.998] | 2.674 [2.493, 2.735] | 2.197 [2.077, 2.248] | 0.706 [0.603, 0.785] |

## Process CPU per verified download

Predeclared requirements. Six complete windows per arm. Require socket ownership, 20 active process ticks each on driver and server, and report all late completions. No idle subtraction. Require all paired differences outside the maximum absolute same-binary difference and on the same side of zero for a resolved CPU direction. A window outside 1% of planned duration, >=1% late starts or any scheduled delay of 200 ms suppresses direction.

The direction refers to Coaptic server CPU relative to this row. Paired differences subtract the row from Coaptic in each round. Positive means more Coaptic CPU. Intervals are observed ranges. Cycle counts stay in cycles. A separated difference in this configuration cannot establish feature parity.

| Server | Both ≥20 ticks | Server µs | Driver µs | Paired Δ µs | Paired Δ % | Paired Δ cycles % | Direction |
|---|---:|---:|---:|---:|---:|---:|---|
| coaptic da69b49 | 6 | 330.647 [287.073, 374.221] | 799.705 [763.821, 820.210] | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] | control |
| libcoap 4.3.5 | 6 | 381.910 [287.073, 430.610] | 840.715 [799.705, 932.989] | -82.021 [-92.274, 87.147] | -19.378 [-23.684, 30.357] | -12.494 [-14.131, -4.835] | unresolved |
| go-coap 3.6.0 | 5 | 6259.227 [5946.522, 7269.111] | 1066.273 [1035.515, 1102.157] | -5961.901 [-6894.890, -5603.059] | -94.852 [-95.451, -94.224] | -94.638 [-95.054, -94.365] | unresolved |
| coap-rs 0.29.0 | 6 | 643.352 [599.779, 717.684] | 909.920 [871.473, 943.241] | -322.958 [-394.726, -261.442] | -49.623 [-55.556, -43.590] | -50.257 [-51.895, -45.939] | lower |
| aiocoap 0.4.16 | 6 | 4508.592 [4403.502, 5013.533] | 1148.294 [1040.641, 1189.304] | -4211.266 [-4675.197, -4060.039] | -93.086 [-93.578, -91.638] | -92.538 [-93.208, -91.940] | unresolved |
| repeat da69b49 | 6 | 343.463 [297.326, 415.231] | 809.957 [768.947, 856.094] | -20.505 [-92.274, 15.379] | -6.412 [-22.222, 4.688] | -1.937 [-5.760, 8.596] | control |

## Every scheduled window

Each pair shows server / driver. Idle counts cover the recorded idle interval. End private bytes and peak process working sets include runtime overhead. Both overlap. The linked traces retain the exact ordered ACKs. gzip of records >BQQH (lane, send ns, verified ns, ACK length), then exact ACK. Warm times relative to warm start, timed relative to first scheduled release.

| Round | Stack | Work | s | Late | Late starts | p99 ms | Residual p99 ms | Active ticks | Idle ticks | End private KiB | Peak KiB | Schedule maintained | Evidence |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| 1 | coaptic | 3048 | 12.0001 | 0 | 0 | 2.638 | 0.781 | 56 / 156 | 0 / 0 | 848 / 115840 | 4944 / 188212 | True | [counters](long-blocks/00.json) · [wire](long-blocks/00.bin.gz) |
| 1 | libcoap | 3048 | 12.0002 | 0 | 0 | 2.663 | 0.778 | 73 / 166 | 0 / 0 | 908 / 117872 | 5348 / 188212 | True | [counters](long-blocks/01.json) · [wire](long-blocks/01.bin.gz) |
| 1 | repeat | 3048 | 12.0005 | 0 | 0 | 2.696 | 0.781 | 58 / 155 | 0 / 0 | 844 / 118156 | 4944 / 188212 | True | [counters](long-blocks/02.json) · [wire](long-blocks/02.bin.gz) |
| 1 | go-coap | 3048 | 19.9861 | 2346 | 2238 | 7795.275 | 0.679 | 1231 / 206 | 0 / 0 | 74336 / 117976 | 35104 / 188212 | False | [counters](long-blocks/03.json) · [wire](long-blocks/03.bin.gz) |
| 1 | aiocoap | 3048 | 14.4626 | 3048 | 3036 | 2461.015 | 0.015 | 872 / 203 | 0 / 0 | 208784 / 118732 | 216808 / 188212 | False | [counters](long-blocks/04.json) · [wire](long-blocks/04.bin.gz) |
| 1 | coap-rs | 3048 | 12.0003 | 0 | 0 | 3.085 | 0.769 | 126 / 177 | 0 / 0 | 1084 / 117340 | 5252 / 188212 | True | [counters](long-blocks/05.json) · [wire](long-blocks/05.bin.gz) |
| 2 | libcoap | 3048 | 12.0001 | 0 | 0 | 2.755 | 0.774 | 65 / 156 | 0 / 0 | 928 / 116224 | 5364 / 188212 | True | [counters](long-blocks/06.json) · [wire](long-blocks/06.bin.gz) |
| 2 | go-coap | 3048 | 19.8068 | 2307 | 2234 | 7622.013 | 0.712 | 1183 / 215 | 0 / 0 | 73932 / 117396 | 34736 / 188212 | False | [counters](long-blocks/07.json) · [wire](long-blocks/07.bin.gz) |
| 2 | coaptic | 3048 | 12.0002 | 0 | 0 | 2.652 | 0.776 | 63 / 149 | 0 / 0 | 852 / 117860 | 4948 / 188212 | True | [counters](long-blocks/08.json) · [wire](long-blocks/08.bin.gz) |
| 2 | coap-rs | 3048 | 12.0000 | 0 | 0 | 3.044 | 0.778 | 140 / 170 | 0 / 0 | 1056 / 117880 | 5260 / 188212 | True | [counters](long-blocks/09.json) · [wire](long-blocks/09.bin.gz) |
| 2 | repeat | 3048 | 12.0003 | 0 | 0 | 2.634 | 0.778 | 81 / 157 | 0 / 0 | 852 / 117916 | 4940 / 188212 | True | [counters](long-blocks/10.json) · [wire](long-blocks/10.bin.gz) |
| 2 | aiocoap | 3048 | 14.7647 | 3048 | 3032 | 2757.489 | 0.015 | 890 / 219 | 0 / 0 | 209360 / 118360 | 217004 / 188212 | False | [counters](long-blocks/11.json) · [wire](long-blocks/11.bin.gz) |
| 3 | go-coap | 3048 | 20.5991 | 2303 | 2184 | 8398.472 | 0.687 | 1221 / 211 | 0 / 0 | 72804 / 119096 | 34272 / 188212 | False | [counters](long-blocks/12.json) · [wire](long-blocks/12.bin.gz) |
| 3 | coap-rs | 3048 | 12.0004 | 0 | 0 | 3.084 | 0.770 | 123 / 178 | 0 / 0 | 1104 / 118816 | 5260 / 188212 | True | [counters](long-blocks/13.json) · [wire](long-blocks/13.bin.gz) |
| 3 | libcoap | 3048 | 12.0001 | 0 | 0 | 2.876 | 0.781 | 76 / 174 | 0 / 0 | 920 / 118684 | 5352 / 188212 | True | [counters](long-blocks/14.json) · [wire](long-blocks/14.bin.gz) |
| 3 | aiocoap | 3048 | 14.8881 | 3048 | 3040 | 2872.357 | 0.015 | 886 / 232 | 0 / 0 | 209676 / 117872 | 217204 / 188212 | False | [counters](long-blocks/15.json) · [wire](long-blocks/15.bin.gz) |
| 3 | coaptic | 3048 | 12.0001 | 0 | 0 | 2.704 | 0.777 | 58 / 160 | 0 / 0 | 848 / 117760 | 4944 / 188212 | True | [counters](long-blocks/16.json) · [wire](long-blocks/16.bin.gz) |
| 3 | repeat | 3048 | 12.0004 | 0 | 0 | 2.735 | 0.774 | 64 / 159 | 0 / 0 | 844 / 117788 | 4944 / 188212 | True | [counters](long-blocks/17.json) · [wire](long-blocks/17.bin.gz) |
| 4 | coap-rs | 3048 | 12.0003 | 0 | 0 | 3.093 | 0.779 | 134 / 182 | 0 / 0 | 1048 / 119516 | 5248 / 188212 | True | [counters](long-blocks/18.json) · [wire](long-blocks/18.bin.gz) |
| 4 | aiocoap | 3048 | 14.5472 | 3048 | 3034 | 2525.179 | 0.014 | 873 / 203 | 0 / 0 | 209188 / 119124 | 217124 / 188212 | False | [counters](long-blocks/19.json) · [wire](long-blocks/19.bin.gz) |
| 4 | go-coap | 3048 | 23.2037 | 2274 | 2164 | 10916.067 | 0.694 | 1418 / 208 | 0 / 0 | 73928 / 119124 | 34272 / 188212 | False | [counters](long-blocks/20.json) · [wire](long-blocks/20.bin.gz) |
| 4 | repeat | 3048 | 12.0007 | 0 | 0 | 2.722 | 0.776 | 70 / 167 | 0 / 0 | 852 / 119124 | 4944 / 188212 | True | [counters](long-blocks/21.json) · [wire](long-blocks/21.bin.gz) |
| 4 | libcoap | 3048 | 12.0002 | 0 | 0 | 2.772 | 0.777 | 56 / 159 | 0 / 0 | 916 / 118924 | 5352 / 188212 | True | [counters](long-blocks/22.json) · [wire](long-blocks/22.bin.gz) |
| 4 | coaptic | 3048 | 12.0002 | 0 | 0 | 2.671 | 0.785 | 73 / 156 | 0 / 0 | 840 / 119968 | 4936 / 188212 | True | [counters](long-blocks/23.json) · [wire](long-blocks/23.bin.gz) |
| 5 | aiocoap | 3048 | 14.5118 | 3048 | 3032 | 2501.538 | 0.015 | 859 / 232 | 0 / 0 | 208904 / 118120 | 216764 / 188212 | False | [counters](long-blocks/24.json) · [wire](long-blocks/24.bin.gz) |
| 5 | repeat | 3048 | 12.0001 | 0 | 0 | 2.653 | 0.760 | 64 / 167 | 0 / 0 | 856 / 119080 | 4944 / 188212 | True | [counters](long-blocks/25.json) · [wire](long-blocks/25.bin.gz) |
| 5 | coap-rs | 3048 | 12.0003 | 0 | 0 | 3.063 | 0.789 | 125 / 173 | 0 / 0 | 1052 / 116368 | 5260 / 188212 | True | [counters](long-blocks/26.json) · [wire](long-blocks/26.bin.gz) |
| 5 | coaptic | 3048 | 12.0003 | 0 | 0 | 2.603 | 0.771 | 67 / 149 | 0 / 0 | 848 / 118052 | 4940 / 188212 | True | [counters](long-blocks/27.json) · [wire](long-blocks/27.bin.gz) |
| 5 | go-coap | 3048 | 19.3410 | 2270 | 2146 | 7152.306 | 0.619 | 1160 / 202 | 0 / 0 | 73796 / 119032 | 34800 / 188212 | False | [counters](long-blocks/28.json) · [wire](long-blocks/28.bin.gz) |
| 5 | libcoap | 3048 | 12.0004 | 0 | 0 | 2.530 | 0.762 | 84 / 162 | 0 / 0 | 912 / 118724 | 5352 / 188212 | True | [counters](long-blocks/29.json) · [wire](long-blocks/29.bin.gz) |
| 6 | repeat | 3048 | 12.0002 | 0 | 0 | 2.493 | 0.776 | 77 / 150 | 0 / 0 | 848 / 120760 | 4940 / 188212 | True | [counters](long-blocks/30.json) · [wire](long-blocks/30.bin.gz) |
| 6 | coaptic | 3048 | 12.0002 | 0 | 0 | 2.725 | 0.768 | 66 / 158 | 0 / 0 | 840 / 117088 | 4940 / 188212 | True | [counters](long-blocks/31.json) · [wire](long-blocks/31.bin.gz) |
| 6 | aiocoap | 3048 | 17.0149 | 3048 | 3042 | 4934.779 | 0.015 | 978 / 229 | 0 / 0 | 209572 / 119552 | 217424 / 188212 | False | [counters](long-blocks/32.json) · [wire](long-blocks/32.bin.gz) |
| 6 | libcoap | 3048 | 12.0000 | 0 | 0 | 2.919 | 0.776 | 81 / 182 | 0 / 0 | 888 / 118852 | 5336 / 188212 | True | [counters](long-blocks/33.json) · [wire](long-blocks/33.bin.gz) |
| 6 | coap-rs | 3048 | 12.0001 | 0 | 0 | 3.232 | 0.781 | 117 / 184 | 0 / 0 | 1052 / 119168 | 5256 / 188212 | True | [counters](long-blocks/34.json) · [wire](long-blocks/34.bin.gz) |
| 6 | go-coap | 2000 prefix | ValueError overrun | — | — | — | — | — | — | — | — | — | [counters](long-blocks/35.json) · [wire](long-blocks/35.bin.gz) |

## Interrupted windows

The driver reports the stop reason. Only verified downloads count. Delays start at scheduled release and include queueing. No final process snapshot exists for a prefix. Unverified work includes releases the driver may never have sent.

| Server | Round | Stop | Verified prefix | Late in prefix | At least 200 ms | Unverified of 3,048 | Last observed ACK (s) |
|---|---:|---|---:|---:|---:|---:|---:|
| [go-coap](long-blocks/35.bin.gz) | 6 | ValueError overrun | 2000 | 1455 | 1009 | 1048 | 19.2655 |
