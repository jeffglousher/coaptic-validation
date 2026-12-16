# NON Observe on Windows loopback

[CoAP#4 TD_COAP_OBS_02](../../tests/plugtest/td-coap4/block.yml#L405) asks for periodic
non-confirmable updates and checks that the client receives the information.
This supplementary schedule runs a stock libcoap 4.3.5 client against an
aiocoap 0.4.16 server and the reverse direction. It also exercises each of the
four roles against a wire fixture. The coap-rs direction in the original
App roster remains untested. No extrapolation to other peers or topologies.

## Procedure and limits

Each endpoint runs in a fresh process on IPv4 loopback. A relay records
the datagram before forwarding its original bytes. The native servers
register a public observable resource. They produce text/plain values
0, 1 and 2 with changes five seconds apart. The clients print every native
delivery. The wire responder starts at 0xffffff to exercise wraparound.
Treat a missing native receipt as a failure even when the wire looks correct.
The relay clock bounds the scenario. It provides no performance ranking.

The frozen [five-second receipt](fixtures/non-observe-5s.json) covers six
exchanges and 24 datagrams. The original two-second diagnostic remains
identified by its hash in [the reader](observe_non_receipt.py). That earlier
schedule established no RTT estimate. The repeat uses the Plugtest example
interval and checks that each gap lies between three and six seconds.
[RFC 7641 section 4.5.1](https://www.rfc-editor.org/rfc/rfc7641.html#section-4.5.1)
recommends a minimum of three seconds without an estimate. A compliant
schedule alone cannot test an endpoint's response to overload. The test
ends well before the 24-hour liveness requirement.

The client issues a NON GET for /obs-non with an empty Observe option.
The same token must appear on every response. Check the sender's own MID
space, format continuity and 24-bit serial order under
[RFC 7252 sections 4.3–4.4](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.3)
and [RFC 7641 sections 3.4 and 4](https://www.rfc-editor.org/rfc/rfc7641.html#section-3.4).
The TD note uses 256 seconds. The RFC's 128-second freshness fallback
governs. Neither interval is reached. The precise bodies, pacing bounds
and all-NON rule are fixture choices. An occasional CON permitted by
the RFC would miss this narrower fixture. Retain that distinction when
investigating a failure.

## Reproduce

Run from cross-library/benchmark. For offline replay use the locked
Python dependencies and run `python -B observe_non_receipt.py`. Add
`--stage STAGE` to compare the original plan, individual sidecars,
build logs, stock revision, executable and archive. The retained MSVC
build used Visual Studio 17 2022 x64, CMake 4.4.3 and Release. The
multi-configuration generator selects Release at build time. The
CMake configure summary alone does not identify the built profile.

For an independent capture use a clean validation checkout at
14269a4f2e4e41b56466f0e8c52af8ea0c0d1d1d and Python 3.14.4 with
requirements-existing.txt. Use Windows PowerShell 5.1 for UTF-16 logs,
an empty private stage with an absolute forward-slash path, and an
existing stock clone containing 851533c3cf63d16984d370ce39d586ecb3694971.
Use CMake on PATH. The stock build generates tests/test_common.h.
All tracked sources must stay clean.

```powershell
git clone --no-checkout --no-tags -- $stock "$stage/stock"
git -C "$stage/stock" checkout --detach 851533c3cf63d16984d370ce39d586ecb3694971
cmake -S ../peers/observe-non -B "$stage/build" -G "Visual Studio 17 2022" -A x64 "-DLIBCOAP_SOURCE=$stage/stock" | Tee-Object -FilePath "$stage/configure.log"
cmake --build "$stage/build" --config Release --target non-observe --parallel 2 | Tee-Object -FilePath "$stage/build.log"
python -B observe_non.py "$stage/attempt-1" --capture "$stage"
python -B observe_non.py "$stage/attempt-1" --verify $receipt
```

Use the new SHA-256 printed on capture as $receipt and keep it separately.
Fresh runs have different ports, MIDs, build identities and times. Verify
the roster and underlying traces before accepting a new receipt. The
dated reader only accepts the independently reviewed record. Digests
detect changes relative to a trusted checkout. They cannot authenticate
the author or an entirely substituted acquisition environment.
