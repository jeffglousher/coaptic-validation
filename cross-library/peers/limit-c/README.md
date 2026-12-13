# libcoap client admission and NSTART

This fixture covers the transmission rule in [RFC 7252 §4.7](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.7)
for two concurrent calls to one IPv4 loopback peer. It uses a single unprotected
UDP session. A successful call to `coap_send` returns a message ID even when
the library queues the PDU for later transmission. The origin verifies when
each datagram actually appears. This case does not establish queue depth,
heap use, refusal at a capacity ceiling, or equivalence to Coaptic Call slots.

## Native path

The adapter takes `version` or `read PORT`. After `READY`, stdin accepts
`GET 1`, `GET 2`, `CHECK`, `GET 3`, `GET 4`, `CHECK`, `STOP` in that order.
The parent controls the schedule. The process has a ten-second watchdog.

* Each GET immediately uses `coap_session_new_token`, `coap_new_pdu`,
  `coap_add_token`, `coap_add_option` and `coap_send`. A SUBMIT line records
  the returned MID, token, `coap_session_get_nstart` and local UDP port.
  The application retains four receipt records and never queues outgoing PDUs.
* Nonblocking pipe reads let `coap_io_process(context, 10)` process timers
  and UDP during the hold. CHECK reports completed calls and elapsed native
  ticks since the second submission. It does not release or resend anything.
* `coap_register_response_handler` receives the native ACK. Each RESULT
  reports the index, raw code, MID, token and exact application bytes. The
  independent origin withholds A's ACK for at least 400 ms after admission
  of B. It requires at least five completed polls and at least 375 ms of
  native elapsed time. Every host event has a two-second limit and the
  complete post-READY sequence has a seven-second limit.
* The origin independently verifies B on the wire, A's callback, then B's
  ACK and callback. A's callback may arrive after B has already been sent.
  It checks a 120 ms quiet interval after each cycle and once after exit.
  Admission, native polling, socket identity and full byte checks are all
  required. The application challenge is a 16-byte SHA-256 prefix over a
  private run seed, one-byte request index and complete request.
* The code under test is stock libcoap at
  `851533c3cf63d16984d370ce39d586ecb3694971`. In that revision,
  `src/coap_net.c` calls `coap_session_delay_pdu` at NSTART and
  `coap_session_connected` upon ACK. The latter flushes the delay queue
  in `src/coap_session.c`. The oracle does not inspect private structures.

## Build and run

Use the benchmark [libcoap preparation](../../../tools/benchmark/peers/libcoap/CMakeLists.txt)
and the [replay environment](../../benchmark/requirements-replay.txt).
Use CMake 4.4.3 and Visual Studio 17 2022 with MSVC 19.44.35228.0 for the
recorded Windows profile. The variables below refer to an unmodified pinned
libcoap checkout, an unprotected upload build containing
`native/libcoap/Release/coap-3.lib`, and a **new** stage outside the checkout.
The retained archive SHA-256 is
`24a5a1e4a8bb7a3c5d4e1605d16316606868a03edbb93abcb8dce525ab40b5e8`.
Omitting `LIBCOAP_UPLOAD_BUILD` builds the stock source for development.
The retained-profile recorder requires the exact previously built archive.

Run from this directory in PowerShell. On the shared build host, prefix the
configure and build commands with
`agent-resources run --id coaptic-core-reusable --directory $PWD.Path --`
to hold the registered lease. Use a fresh stage so configuration and
compilation both appear in the log. Keep the raw log private.

```powershell
$ErrorActionPreference = 'Stop'
$stage = $env:LIMIT_C_STAGE
$lib = $env:LIBCOAP_SOURCE
$upload = $env:LIBCOAP_UPLOAD_BUILD
New-Item -ItemType Directory -Path $stage | Out-Null
$log = Join-Path $stage 'build.log'
cmake --version | Set-Content -Encoding utf8 $log
cmake -S . -B $stage -G 'Visual Studio 17 2022' -A x64 "-DLIBCOAP_SOURCE=$lib" "-DLIBCOAP_UPLOAD_BUILD=$upload" |
    Add-Content -Encoding utf8 $log
if ($LASTEXITCODE) { throw 'configure failed' }
cmake --build $stage --config Release --target limit-libcoap --parallel 1 --verbose |
    Add-Content -Encoding utf8 $log
if ($LASTEXITCODE) { throw 'build failed' }
function Get-LimitSourceDigest($path) {
    python -B -c "import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes().replace(b'\r\n',b'\n')).hexdigest())" $path
}
"Source SHA256 $(Get-LimitSourceDigest 'limit-libcoap.c')" | Add-Content -Encoding utf8 $log
"CMake SHA256 $(Get-LimitSourceDigest 'CMakeLists.txt')" | Add-Content -Encoding utf8 $log
$exe = Join-Path $stage 'Release/limit-libcoap.exe'
"Executable SHA256 $((Get-FileHash $exe).Hash.ToLowerInvariant())" | Add-Content -Encoding utf8 $log
Set-Location ../../benchmark
python -B -m unittest test_libcoap_limit
python -B libcoap_limit.py "$stage/pilot.json" --capture $stage --diagnostic
```

Only a clean acquisition without `--diagnostic` can be considered for the
release matrix. Pin its collecting suite commit and normalized JSON digest
in the release manifest before replaying it with
`python -B libcoap_limit.py RECORD.json --suite COMMIT --sha256 DIGEST`.
Inspect interrupted traces separately. A failed acquisition cannot generate
a passing release record.
