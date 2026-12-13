# Allocated table pin experiment

**Withheld.** Inline size check PASS. Process memory and timing qualification PARTIAL.

Baseline [6b539f1e973ce1141f57dea1e4b5731778fffbca](pins-before.json) and experiment [f26e66a15a2fd4f4a49bc2851cef217166903d44](pins-after.json). Validation 370ffd46056981993009337b8ae2470cebc04684. The same baseline client ran both campaigns. The baseline used the exact executables of the previous fresh development build. All four candidate binaries and Coaptic rebuilt. Both campaigns verified 1,024 CON GETs each, plus nine reliability phases, two synchronous Observe proofs and six core probes.

One complete before and one after, 60 seconds per prepared run. No individual retries. Retain every failure. All 32 socket cells, nine reliability phases, two Observe proofs and six separate core probes required.

Remove one empty vector header from each of three unpinned tables. Save 72 inline bytes on both allocated Service server modes. Keep all fixed server sizes, requested pool sizes, storage dimensions and client images unchanged. No peak, CPU or timing qualification. Report all median timing movements.

The allocated client is frozen as a control. Its measurement cannot establish a benefit for a client rebuilt against the change. Keep borrowed futures separate and compare sizes.

After the before run and before building the candidate, add a diagnostic for the Windows residency loss at 42be1f7. Keep the signed post-read server working set and private commit changes and image file sizes in bytes for each pair, separately from inline and pool accounting. Do not adopt on process regressions or inconclusive evidence. A single fixed-order pair per profile cannot resolve residency or throughput. No ranking or threshold adjustment.

Server image on disk 9,191,936 → 9,175,552 B. After each measured window we sampled the server working set and private commit. These are overlapping process observations, separate from the App sizes and the image file. A positive change means the experiment used more. Unchanged fixed layouts provide a check on process variation across builds. The earlier 42be1f7 working set loss in 32 of 32 pairs used a different build and workload. See Coaptic architecture/requirements/TABLE-PINS-WINDOWS-20261130.md.

| Profile | Mode | Protection | App B | Pool B | Future B | Working set B | Change B | Private B | Change B | Median µs | Change µs |
|---|---|---|---|---:|---:|---|---:|---|---:|---|---:|
| [small-device](pins-before.json#/cells/0) | [coaptic-mio](pins-after.json#/cells/0) | unprotected | 12824 → 12824 | 0 | — | 6049792 → 6029312 | -20480 | 1179648 → 1179648 | +0 | 33.75 → 33.55 | -0.20 |
| [small-device](pins-before.json#/cells/1) | [coaptic-async](pins-after.json#/cells/1) | unprotected | 12848 → 12848 | 0 | 12592 | 6311936 → 6279168 | -32768 | 1191936 → 1187840 | -4096 | 15.75 → 27.70 | +11.95 |
| [small-device](pins-before.json#/cells/2) | [coaptic-mio](pins-after.json#/cells/2) | oscore | 12824 → 12824 | 0 | — | 6164480 → 6148096 | -16384 | 1187840 → 1175552 | -12288 | 40.60 → 34.60 | -6.00 |
| [small-device](pins-before.json#/cells/3) | [coaptic-async](pins-after.json#/cells/3) | oscore | 12848 → 12848 | 0 | 12592 | 6422528 → 6418432 | -4096 | 1196032 → 1196032 | +0 | 41.35 → 40.95 | -0.40 |
| [small-blockwise](pins-before.json#/cells/4) | [coaptic-mio](pins-after.json#/cells/4) | unprotected | 26552 → 26552 | 0 | — | 6119424 → 6119424 | +0 | 1187840 → 1187840 | +0 | 108.40 → 113.60 | +5.20 |
| [small-blockwise](pins-before.json#/cells/5) | [coaptic-async](pins-after.json#/cells/5) | unprotected | 26576 → 26576 | 0 | 11496 | 6414336 → 6373376 | -40960 | 1212416 → 1216512 | +4096 | 68.40 → 76.55 | +8.15 |
| [small-blockwise](pins-before.json#/cells/6) | [coaptic-mio](pins-after.json#/cells/6) | oscore | 26552 → 26552 | 0 | — | 6238208 → 6246400 | +8192 | 1196032 → 1204224 | +8192 | 130.80 → 142.05 | +11.25 |
| [small-blockwise](pins-before.json#/cells/7) | [coaptic-async](pins-after.json#/cells/7) | oscore | 26576 → 26576 | 0 | 11496 | 6533120 → 6492160 | -40960 | 1216512 → 1216512 | +0 | 157.75 → 166.75 | +9.00 |
| [small-observe](pins-before.json#/cells/8) | [coaptic-mio](pins-after.json#/cells/8) | unprotected | 25904 → 25904 | 0 | — | 6131712 → 6131712 | +0 | 1191936 → 1191936 | +0 | 113.10 → 114.70 | +1.60 |
| [small-observe](pins-before.json#/cells/9) | [coaptic-async](pins-after.json#/cells/9) | unprotected | 25928 → 25928 | 0 | 11496 | 6393856 → 6393856 | +0 | 1212416 → 1224704 | +12288 | 110.25 → 91.00 | -19.25 |
| [small-observe](pins-before.json#/cells/10) | [coaptic-mio](pins-after.json#/cells/10) | oscore | 25904 → 25904 | 0 | — | 6234112 → 6242304 | +8192 | 1191936 → 1200128 | +8192 | 132.65 → 141.00 | +8.35 |
| [small-observe](pins-before.json#/cells/11) | [coaptic-async](pins-after.json#/cells/11) | oscore | 25928 → 25928 | 0 | 11496 | 6496256 → 6496256 | +0 | 1208320 → 1216512 | +8192 | 166.45 → 164.05 | -2.40 |
| [device-fixed](pins-before.json#/cells/12) | [coaptic-mio](pins-after.json#/cells/12) | unprotected | 54128 → 54128 | 0 | — | 6234112 → 6221824 | -12288 | 1282048 → 1290240 | +8192 | 53.90 → 54.75 | +0.85 |
| [device-fixed](pins-before.json#/cells/13) | [coaptic-async](pins-after.json#/cells/13) | unprotected | 54152 → 54152 | 0 | 11560 | 6455296 → 6430720 | -24576 | 1236992 → 1241088 | +4096 | 67.55 → 65.65 | -1.90 |
| [device-fixed](pins-before.json#/cells/14) | [coaptic-mio](pins-after.json#/cells/14) | oscore | 54128 → 54128 | 0 | — | 6348800 → 6348800 | +0 | 1290240 → 1294336 | +4096 | 114.15 → 71.80 | -42.35 |
| [device-fixed](pins-before.json#/cells/15) | [coaptic-async](pins-after.json#/cells/15) | oscore | 54152 → 54152 | 0 | 11560 | 6582272 → 6557696 | -24576 | 1257472 → 1249280 | -8192 | 84.60 → 85.30 | +0.70 |
| [gateway-fixed](pins-before.json#/cells/16) | [coaptic-mio](pins-after.json#/cells/16) | unprotected | 92808 → 92808 | 0 | — | 6320128 → 6328320 | +8192 | 1380352 → 1376256 | -4096 | 178.20 → 107.60 | -70.60 |
| [gateway-fixed](pins-before.json#/cells/17) | [coaptic-async](pins-after.json#/cells/17) | unprotected | 92832 → 92832 | 0 | 11752 | 6512640 → 6500352 | -12288 | 1302528 → 1310720 | +8192 | 130.25 → 137.70 | +7.45 |
| [gateway-fixed](pins-before.json#/cells/18) | [coaptic-mio](pins-after.json#/cells/18) | oscore | 92808 → 92808 | 0 | — | 6434816 → 6447104 | +12288 | 1384448 → 1380352 | -4096 | 222.35 → 141.60 | -80.75 |
| [gateway-fixed](pins-before.json#/cells/19) | [coaptic-async](pins-after.json#/cells/19) | oscore | 92832 → 92832 | 0 | 11752 | 6631424 → 6619136 | -12288 | 1306624 → 1306624 | +0 | 168.55 → 173.25 | +4.70 |
| [service-datagram](pins-before.json#/cells/20) | [coaptic-mio](pins-after.json#/cells/20) | unprotected | 169400 → 169400 | 0 | — | 6455296 → 6447104 | -8192 | 1585152 → 1585152 | +0 | 28.95 → 28.85 | -0.10 |
| [service-datagram](pins-before.json#/cells/21) | [coaptic-async](pins-after.json#/cells/21) | unprotected | 169424 → 169424 | 0 | 13552 | 6643712 → 6619136 | -24576 | 1519616 → 1519616 | +0 | 43.50 → 47.25 | +3.75 |
| [service-datagram](pins-before.json#/cells/22) | [coaptic-mio](pins-after.json#/cells/22) | oscore | 169400 → 169400 | 0 | — | 6569984 → 6574080 | +4096 | 1589248 → 1593344 | +4096 | 37.35 → 37.35 | +0.00 |
| [service-datagram](pins-before.json#/cells/23) | [coaptic-async](pins-after.json#/cells/23) | oscore | 169424 → 169424 | 0 | 13552 | 6758400 → 6742016 | -16384 | 1527808 → 1531904 | +4096 | 45.30 → 44.60 | -0.70 |
| [service-fixed](pins-before.json#/cells/24) | [coaptic-mio](pins-after.json#/cells/24) | unprotected | 310184 → 310184 | 0 | — | 6819840 → 6844416 | +24576 | 1888256 → 1896448 | +8192 | 472.85 → 434.20 | -38.65 |
| [service-fixed](pins-before.json#/cells/25) | [coaptic-async](pins-after.json#/cells/25) | unprotected | 310208 → 310208 | 0 | 12136 | 7020544 → 7012352 | -8192 | 1810432 → 1814528 | +4096 | 968.55 → 763.50 | -205.05 |
| [service-fixed](pins-before.json#/cells/26) | [coaptic-mio](pins-after.json#/cells/26) | oscore | 310184 → 310184 | 0 | — | 6934528 → 6950912 | +16384 | 1896448 → 1892352 | -4096 | 564.40 → 905.65 | +341.25 |
| [service-fixed](pins-before.json#/cells/27) | [coaptic-async](pins-after.json#/cells/27) | oscore | 310208 → 310208 | 0 | 12136 | 7131136 → 7127040 | -4096 | 1818624 → 1818624 | +0 | 1162.95 → 719.20 | -443.75 |
| [service-allocated](pins-before.json#/cells/28) | [coaptic-mio](pins-after.json#/cells/28) | unprotected | 30712 → 30640 | 282000 | — | 6463488 → 6479872 | +16384 | 1503232 → 1499136 | -4096 | 697.20 → 680.90 | -16.30 |
| [service-allocated](pins-before.json#/cells/29) | [coaptic-async](pins-after.json#/cells/29) | unprotected | 30736 → 30664 | 282000 | 12136 | 6758400 → 6778880 | +20480 | 1544192 → 1552384 | +8192 | 575.95 → 650.20 | +74.25 |
| [service-allocated](pins-before.json#/cells/30) | [coaptic-mio](pins-after.json#/cells/30) | oscore | 30712 → 30640 | 282000 | — | 6565888 → 6582272 | +16384 | 1507328 → 1503232 | -4096 | 654.30 → 683.60 | +29.30 |
| [service-allocated](pins-before.json#/cells/31) | [coaptic-async](pins-after.json#/cells/31) | oscore | 30736 → 30664 | 282000 | 12136 | 6860800 → 6881280 | +20480 | 1560576 → 1560576 | +0 | 711.80 → 723.25 | +11.45 |
