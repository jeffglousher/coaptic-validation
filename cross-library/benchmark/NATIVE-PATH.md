# Reproduce the 64-byte server path comparison

[Inspect the signed differences and individual receipts](evidence/windows-20261211/extended/NATIVE-PATH.md).
This diagnostic follows the two-client runs where Coaptic consumed more server
cycles than libcoap on every 64-byte rotation. Here one native client sends
one CON GET at a time. Changing the server path can also change runtime work,
buffer sizes and wait behavior. This test cannot identify an individual cause.

## Replay without network or device access

From `cross-library/benchmark` in the validation checkout, run
`python -B -m unittest test_server_path` with the benchmark environment,
then `python -B release_progress.py` to check the generated views. Use
`python -B audit_release.py --require-ready` for the complete release gate.
The gate reports open cells separately from replay errors.

The [original plan](evidence/windows-20261211/extended/native-path/complete/plan.json)
freezes the inputs, comparison rules and time and byte limits. Replay checks
the archived controller, binary digests, suite sources, separate preflight
controls, window order, process bindings and denominators. This establishes
consistency with the recorded sources. It cannot independently attest to the
compiler or the host. The operator observed an earlier checker in the staging
directory. Neither receipt set identifies the imported module path. Its first receipt and seal are retained and excluded.

## Collect a new private sample

Use the [native Windows build procedure](SECURE.md) and the exact
[build manifest](evidence/windows-20261211/extended/native-path/complete/plan.json).
The existing executables were built at Coaptic 1cb9dfc and matched the
two-client stage. Work from clean validation 1dfb109 with Coaptic 2c7dcf3
at its coaptic path. Only PLAN.md differs from the build. Save the
[frozen controller](evidence/windows-20261211/extended/native-path/controller.py.txt)
as `native-path-2c7dcf3.py` with LF endings in that private stage.
Run from the pinned validation root in PowerShell using the stage interpreter
(Python 3.14.4, psutil 7.2.2). Set `$stage` to its absolute path first.

```powershell
$env:PYTHONPATH="$PWD/cross-library/benchmark;$PWD/tools/benchmark;$PWD/tools/interop"
$env:PYTHONNOUSERSITE="1"
& "$stage/existing-285/env/Scripts/python.exe" -P -B -u "$stage/native-path-2c7dcf3.py" new-path-trial
```

Use an absent output name. Safe path mode excludes the directory containing
the script from implicit imports. The controller checks exact inputs before
acquisition. A different build needs its own recorded binary identities and
a new comparison. Keep both seals. Never replace an archived result with a
retry. The 600 s and 6 MiB limits apply per attempt.

## Interpret the comparison

All paths serve the same 64-byte representation of /bench with ETag and a
piggybacked 2.05 response. See RFC 7252
[§4.7](https://www.rfc-editor.org/rfc/rfc7252#section-4.7),
[§5.2.1](https://www.rfc-editor.org/rfc/rfc7252#section-5.2.1) and
[§5.3](https://www.rfc-editor.org/rfc/rfc7252#section-5.3).
The same two-port preflight requests run before timing. During the direct
trials the native client verifies the body. There is no inline relay.

Each round contains two samples of each server. A is async, B is Mio,
C is stock libcoap. The order is ABCCBA, BCAACB, CABBAC. Means are paired
within a round. The noisiest same-path repeat among the two compared modes
sets the minimum gap. All three signed differences must exceed that gap
with a consistent sign. This screens repeatability. It supplies no confidence interval. Keep process cycles and CPU time separate. Directional CPU claims
also require all timing, tick and agreement checks in the plan. The release
matrix does not borrow results between one-client and two-client trials.
