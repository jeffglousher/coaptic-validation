# Protected complete-operation comparison

Use [the trial ledger](evidence/windows-20261211/extended/SECURE.md)
for the results. The OSCORE CPU view in the
[offline comparison](evidence/windows-20261211/extended/index.html)
reads the same [record](evidence/windows-20261211/extended/progress.json).
This screen addresses the steady, single-client, established-context part
of [Coaptic #650](https://github.com/jeffglousher/coaptic/issues/650).
Neither the screen nor a directional difference qualifies a product.

## Eligibility frozen before measurement

The 51e3130 harness uses one native Coaptic client for both servers.
Coaptic async and stock libcoap provide the same observable service for
this profile. An IPv4 loopback CON GET of /bench returns an empty ACK,
a separate confirmable response and a final ACK. The 64-byte response
uses one exchange. The 4,096-byte representation uses four 1,024-byte
blocks. The servers share the fixture ETag, content format 42 and
deterministic payload pattern. Both use volatile OSCORE with
AES-CCM-16-64-128, HKDF SHA-256 and a 32-entry replay window.
C processes an additional Echo transaction before timing. Authentication,
security state and the separate response are part of the comparison.

The piggybacked peers in the [other OSCORE trials](PROVIDERS.md) do not
offer this same exchange. The supplemental Go adapter also has a 64-entry
replay window. Neither the strongest peer across other profiles nor a
general performance ranking follows. Use the timing targets separately
for every workload.

- [RFC 7252 §5.2.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.2.2)
  describes separate responses.
- [RFC 7959 §2.4](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.4)
  describes Block2 transfers.
- [RFC 8613 §§7.4 and 8](https://www.rfc-editor.org/rfc/rfc8613.html#section-8)
  cover replay and protected message processing. No power-loss, persistent
  sequence, discovery, rekey or handshake latency inference follows.

## Shared transfer metadata on 1cb9dfc

Validation 7b203e0 prepared the four release programs for Coaptic
1cb9dfc. All four required compilation events have fresh=false. Use
`python secure_campaign.py STAGE WINDOWS --metadata` with a new output
directory outside the suite. The pinned C server, native sources, driver,
flags, compiler, workload, timer controls, byte budgets and acceptance
thresholds match the 16-second candidate run below. All four independent
relay samples must finish before the first timed window starts. A pilot
or 40-second substitution is invalid for this build.

Before acquisition, four separate 32-read probes identified the storage
ledger for each server and payload. Each entry of the single timing
vector stores three eight-byte fields. The vector grows from 32 entries
in a probe to 6,400 in a full window. Only this reservation changes.
Layout probes contribute no numbers to the benchmark. The same new Rust client exercises both
servers. Neither the client nor the server is held constant between Rust
revisions. Keep the two payloads and all prior campaigns separate.

The [audited ledger](evidence/windows-20261211/extended/SECURE.md)
keeps all 32 windows. Per server, 51,200 reads completed at each
size. At 64 B, Coaptic missed 266 deadlines and C missed 11. At
4,096 B, the counts were 2,515 and 1,716. Both CPU comparisons are
inconclusive. The fourth standalone timer missed 1,530 releases.
Its maximum lag was 473.411 ms. The longest gap between consecutive
releases was 37.130 ms. A backlog can span many releases.

## Frozen repeat on 25207ac

Keep both earlier campaigns intact. Prepare the native Rust binaries on
9290ee1. The first attempt reused the shared cache for all four targets.
Reject that attempt for this repeat. Require an actual compile of all four,
the same flags, compiler, lock, runtime, capacities and stock C artifact,
and the independent untimed OSCORE control before opening the schedule.
Use the same 32 windows, five socket-free controls, clock floor, missed
period budget, byte limits and paired decision. No substitutions or
cross-revision pooling. Include the common native client cost in each row.
The refreshed client precludes attributing between-run changes to the server.

From this folder with the prepared private inputs on the recorded host,
choose a fresh output directory outside the checkout. The driver verifies
the separate wire control first and binds WINDOWS-wire.json.gz to the plan.
A failed control stops the driver before any timing window opens.

```text
python secure_campaign.py STAGE WINDOWS --candidate
```

The rebuilt Coaptic 25207ac run at validation b79da7d retained all 32
windows and four authenticated controls. Preparation used 9290ee1. All
204,800 GETs completed. Coaptic and libcoap missed one deadline each on
64 B and seven versus four on 4 KiB. Two small libcoap windows fell below
20 CPU ticks. Both sizes crossed zero in the paired server differences.
The timer alone missed zero of 32,000 releases. No CPU ranking follows.

## Historical build and provenance

Coaptic 2bcc976 built from the local clean checkout. The compiler receipt
at validation 822ad64 includes new compilation of coaptic, coaptic_tokio,
bench-rust-server and bench-native-client. All four compiler-artifact events
had fresh=false. The driver checks the build and log digests and requires
an unchanged native source tree between preparation and acquisition.
The release build uses Rust 1.99.0 x86_64-pc-windows-msvc, optimization level
3, thin LTO, one code generation unit and alloc, std and oscore features.
The lock digest is part of the manifest. The retained stock C artifact
uses libcoap 851533c, VS 2022 x64 MSVC 19.44.35228.0 Release with
/O2 /Ob2 /DNDEBUG and Mbed TLS 3.6.7. The cache, configuration and build
logs, archive, crypto libraries and executable have separate digests.
Retained host and build paths and the host name stay outside the record.

Check [the collection source](secure_campaign.py), [the verifier](secure_grade.py)
and [cross-window checks](secure_view.py). The full campaign verifies
loopback ownership and the executing images after warmup, before the idle
sample. A process marker joins PID and start time by digest. It is evidence
of the live observation. The exported files alone cannot prove OS ownership.

## Server startup and the second campaign

The first run kept one interrupted attempt. The original check temporarily
bound the server's port. In a synchronized loopback test this forced a
real address-in-use error. A different listener could also satisfy that
probe. The original failure has insufficient evidence to identify its
cause. Keep it in run-1 and do not reuse successful arms in a new round.

Run-2 repeats all 32 slots and all five timer controls from scratch. Only
the acquisition and receipt checks change. Both servers must now own one
unconnected IPv4 UDP socket at the selected loopback address and port.
The runner checks the live direct child for up to one second without
binding another socket or sending a datagram. Unsupported inspection or
an early exit leaves the attempt incomplete. Warmup, post-warmup identity,
resource checks, timing, CPU budgets, binary hashes and grading stay fixed.
The original preparation record is checked by its exact digest. Ordinary
development runs still require a matching build and runtime harness.
Keep the two campaigns separate regardless of their outcomes.

Run the deterministic regression with
`python -B -m unittest test_udp_readiness` from tools/benchmark.
The script covers a competing bind, an unrelated listener, an empty
receive queue after readiness, process exit and permission failures.

## Work and measurement

1. Each attempt uses a new process pair and new security material. The
   native client checks response code, ETag, content format, absence of
   truncation and the complete body before credit. It requires in-deadline
   completion. The arm order is ABDC, BCAD, CDBA, DACB. A and C use
   identical Coaptic bytes. B and D use identical libcoap bytes. Each
   label occupies each position once and every ordered adjacency occurs
   once per payload. Payload order alternates across rounds.
2. One bootstrap and 32 warmups precede one second of idle sampling.
   The recorded startup phase includes initialization and warmup. It cannot
   be used as setup-only latency. The measured phase issues 6,400 GETs
   at 400/s with one request outstanding. The last scheduled dispatch
   is at 15.9975 s. The client sleeps when idle and polls while active.
   Server CPU includes the service, while client CPU includes waiting,
   verification and pacing work. Report both independently.
3. Require 12,800 or 51,200 measured datagrams each way. Total sent with
   bootstrap and warmups is 12,866 or 51,464 for Coaptic, one higher for C.
   All fit the 60,000 datagram ceiling. Preserve each service duration,
   start delay and dispatch index. The untimed control uses the same
   binaries. It cannot prove the contents of every timed packet.
4. Scheduled completion time is start delay plus service. Jitter is p99
   minus median, using nearest ranks. Both late starts and late completions
   must be below 1% at a 2.5 ms period. A count of 64 fails. No scheduled
   completion may reach one second. Both measured and resource-gate
   durations must stay within 1% of 16 seconds. This is a local
   predictability budget, independent of the protocol's timeout rules.
5. Use process user plus system CPU from after warmup to the measured
   signal, excluding report formatting. Idle CPU is separate. Require
   at least 20 observed 15.625 ms CPU ticks at each endpoint per window.
   The [Windows process time API](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes)
   has a reporting unit finer than the observed increments. Process
   cycles are a separate sign check. Do not convert them to time.
6. For each payload and round, average the two copies per stack. Subtract
   the libcoap mean from Coaptic and divide by the libcoap mean for the
   percent change. Preserve the median and full observed range. All four
   signed server differences must agree, exceed the largest absolute
   repeat gap from either stack and exceed two ticks per 6,400 operations.
   The cycle deltas must agree in sign. Any timing or CPU floor miss
   leaves the direction inconclusive. No observed range is a confidence
   interval. No failed window is replaced.

## Isolating timer behavior

The four-window pilot at acc9c36 exposed large release delays despite
adequate process CPU resolution. It remains in the ledger outside the
32-window denominator. The added [timer control](paced_clock.rs)
uses the native client's absolute release offsets without UDP, crypto
or service work. The timer calls sleep even with a zero remaining wait
after the first tick. The native client can dispatch an already due
request immediately when capacity is available. On Windows a
[zero wait can yield](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-sleep).
The timer allocates the sample array before the first release
and serializes after the last. Five controls cost another 80 nominal
seconds. [Rust permits sleep to return late](https://doc.rust-lang.org/std/thread/fn.sleep.html).
The control tests whether delay is observable without a library. It is
unpaired in time with individual GETs. No subtraction or causal allocation
of delay is justified.

## Controlled backlog experiment

Run `python -B catchup_clock.py NEW_PRIVATE_DIRECTORY` on Windows
from a clean checkout. The [predeclared plan](catchup_clock.py)
builds [one program](catchup_clock.rs) with Rust 1.99.0 and records
its digest before launch. Use 16 windows of 256 releases at 400 Hz.
Each of four pauses per window forces at least 16 due slots. A and C always
call sleep after the first slot. B and D skip it when already due.
The four orders balance position and immediate predecessors.

Within each rotation subtract the mean wall time of B and D from
that of A and C over the fixed 64 slots per window. Measure from
the decision timestamp to the release timestamp, including scheduling.
For a pause at p, select p through p+15 even if p+16 is already due.
Require all four differences to clear the largest within-policy
repeat gap in the same direction. Preserve every window and all
timestamps. No socket, CPU ranking, endpoint correction or change
to acceptance follows from this isolated control.

The [replay](catchup_view.py) checks the pinned receipt, predeclared
plan, hash of the reconstructed output, timeline and all forced slots.
A native request can dispatch immediately when already due at admission.
It can still reach a zero wait if the due time passes between two
checks. This synthetic delay comparison cannot count native zero waits
or explain an individual stall. Do not scale it by late GET counts.

## Separate wire evidence

The [independent witness](secure_wire.py) recorded 1,484 datagrams
in four separate native trials at validation 7b06e03. Each used a new
context, one bootstrap, four warmups and 32 measured GETs. The two
C trials also included the initial Echo exchange. Across the four trials,
128 measured reads returned 266,240 useful bytes. The observer used
aiocoap to authenticate both directions during collection. It verified
each fixture body and the correspondence between requests, empty ACKs,
separate responses and their ACKs. Forwarding a final ACK does not prove
that the server processed it. Ephemeral secrets were discarded. The
[external proof digest](secure_view.py) is required because redacted
offline replay cannot repeat live authentication.

## Incomplete measurement

The first full rotation recorded Windows error 10048 on the Coaptic
server before readiness at slot 19. The child could not bind the UDP
address. There was no client report. This attempt stays BLOCKED with
no measured work. Neither a completed window nor a zero-cost sample is
imputed. The first payload therefore has seven complete Coaptic windows
and three complete paired rounds. Its eighth scheduled attempt remains
visible and vetoes a CPU direction. The collector returned a nonzero exit
and retained all other trials under the incomplete manifest.

## Repeat with passive socket ownership checks

Validation 0a8f1ff retained all 204,800 measured completions. The
64-byte paired server CPU differences ranged from −23.30% to +12.86%
with a median of −0.95%. One libcoap server window had only 19 CPU
ticks. At 4 KiB every paired difference was negative, with a median
of −36.29% and range of −50.27% to −34.77%. The largest within-stack
repeat gap was 175.78 µs per read. Both payloads failed timing and the
repeat guard. Neither supports a CPU direction.

Six windows in the last rotation exceeded the deadline budget.
Of 2,103 late starts in libcoap window 27, 1,339 followed an operation
that finished at least one period past this release. In Coaptic window
29, 1,364 of 2,669 late starts met this condition. The last independent
timer missed 263 releases. Earlier timers missed 0, 0, 4 and 0.
Clock delays can occur without a server. These observations do not
apportion the misses to a library, the scheduler or the client.

At 4 KiB the deadline ordering reversed between runs. No endpoint
binary changed. Neither the startup change nor an endpoint optimization
can be credited with the change in ordering from these data.

## Resource boundary

The Coaptic App contains its adapter, which contains UDP scratch. Its
borrowing loop future is separate. The C representation is a heap
allocation borrowed by the stock transfer cache. Concurrent retention
and runtime allocation differ. Keep application sizes and the native
client's limits separate from private bytes and peak working set.
Neither metric is a complete stack/heap attribution. Do not add process
measurements to nested components. The single active transfer does not
establish equal maximum capacities.

## Reproducing the historical 2bcc976 profile

Run the established Windows build recipe in
[the host control procedure](../../tools/benchmark/host_control.md)
with the pinned native workspace and security-enabled stock C adapter.
The following commands start from the validation root. Supply a separate
existing private stage with the pinned C inputs and keep the registered
build wrapper on shared hosts. Use a fresh prepared directory.

```powershell
python -B tools/benchmark/development_suite.py prepare --build-lane coaptic-core-reusable --expected-core 2bcc976d29f089107fd540587a6a479b10e6a3cb --output "$stage/secure-window-build"
Set-Location cross-library/benchmark
rustc +1.99.0 --edition=2024 -C opt-level=3 -C lto=thin -C codegen-units=1 -C debuginfo=0 -C strip=symbols paced_clock.rs -o "$stage/secure-windows-clock.exe"
python -B secure_campaign.py $stage "$stage/secure-windows-new"
python -B secure_witness.py $stage "$stage/secure-windows-wire-new.json.gz"
python -B -m unittest test_secure_grade test_secure_campaign test_secure_view
```

The acquisition is bound to a specific host, compiler, build logs and
artifacts. A new machine, a newly prepared build with a different log
digest or a changed adapter requires a separately reviewed profile with
new receipts before capture. A replay only needs the retained evidence
and test environment. It does not reconstruct the private builds. Keep
new private records outside the checkout until review. The strict release
audit remains open while any delivery axis lacks its required evidence.

## HOST-OSCORE-400-64-40

Two 64 B libcoap windows for 25207ac fell below the 20-tick floor.
To test whether more observation time resolves this, run
`python -B secure_campaign.py STAGE FRESH_OUTPUT --resolution` once.
Use the same three binaries built against 25207ac and 9290ee1. Record
the actual checkout a3a1c4a and verify that only PLAN.md differs. Require
new wire controls first, then 16 independent 64 B windows at 400/s,
16,000 scheduled GETs each (40 s). The client timing vectors grow to
384,000 bytes. All service capacities and the 45 s phase timeout remain
fixed. Keep the five 6,400-release clock controls unchanged.

Use the four original orders ABDC, BCAD, CDBA, DACB. Score independently
of all shorter windows with the identical timing, tick, cycle and repeat
criteria in RESOLUTION_POLICY. Two ticks per window now cost 1,953.125 ns
per completion. Preserve every attempt, including any incomplete window.
No additional trials, pooling, setup cost subtraction or qualification.
Allow up to 1 MiB per compressed window and 16 MiB per campaign.
