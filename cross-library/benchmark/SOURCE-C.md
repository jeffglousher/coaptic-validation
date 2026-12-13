# Reproduce both Windows C fixtures from stock source

Run from `cross-library/benchmark` with Python 3.11 or newer, Git, CMake 4.4.3
and Visual Studio 17 2022 x64 Build Tools with MSVC 19.44.35228.0. Set
`$stage` to a new directory outside the source repositories. Use a short path.
On shared hosts, run the builder under the registered lease.

```powershell
python -B bootstrap_limit.py $stage --libcoap-source $env:LIBCOAP_SOURCE
python -B bootstrap_limit.py $stage --check
```

The input is a local Git checkout at
`851533c3cf63d16984d370ce39d586ecb3694971`. The script imports that exact
commit into an isolated shallow repository from the local Git objects.
As a separate opt-in, replace `--libcoap-source ...` with `--fetch` to fetch
that commit directly from the public upstream. No branch or tag is resolved.
The private checkout isolates upstream generation of `tests/test_common.h`.
Configuration runs there so the upstream version logic reads its own
revision. Git tree `39de87551c2915cbe2af63fe69c06a1445dff2ab` is required.

The build shares the suite's stock libcoap CMake and Windows compatibility
header. One static Release build supplies `Release/common-libcoap.exe`
and `Release/limit-libcoap.exe`. Both must report `libcoap 4.3.5`.
The source receipt records the actual archive digest. A build on a
different host, path or date can produce a different digest. The historical
retained archive remains pinned independently.

Keep the stage and raw log private. They contain workstation paths.
`source-build.json` records hashes, profile and tool versions without local
paths. Verification checks source, configuration, compiler and linker
evidence and files before and after acquisition. Pin the complete acquisition
digest with its suite commit. A valid local receipt alone grants no verdict.
Keep incomplete stages separate and use a fresh directory for a retry.

From the clean suite revision run
`python -B source_limit.py NEW.json --capture STAGE` to measure both
admission cycles. Use the pinned interpreter in CLIENT-SOAK.md. Check a
new private record using the collecting SHA and a separately saved
normalized SHA-256 with `python -B source_limit.py NEW.json --suite SHA --sha256 HASH`.
The integrated auditor also checks a separate digest of the canonical
source-build.json. Obtain that digest at build time. A different C build
needs its own record, pins and review.

The legacy retained archive embedded ed8c0d3 from the validation
repository as its package build identifier. The fresh checkout uses
851533c from libcoap. The revision and tree checks take place before and
after compilation. Both generated headers are pinned. CMake records
ENABLE_THREAD_SAFE=ON but the generated COAP_THREAD_SAFE macro expands
to the token ON. The pinned C source tests it with #if in
src/coap_threadsafe.c and checks its definition in src/coap_net.c.
The latter alone does not establish that lock code was built. This
profile uses one event loop and makes no concurrency claim.

The English MSVC build receipt checker rejects a swapped checkout,
alternate archive or forced header, changed output path, extra
optimization switch and missing version lines. Keep actual retained
failures, including an initial wrong MSBuild target, outside passing
evidence. The tested bootstrap uses local stock Git objects. The
optional remote fetch path is unverified here.
