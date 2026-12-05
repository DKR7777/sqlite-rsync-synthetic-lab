# Representative synthetic SQLite laboratory

Run only in this public synthetic-only repository on the standard Ubuntu 24.04
runner. Explicit trigger: `.representative-request`, or manual workflow dispatch.
The original small-fixture scenario remains unchanged.

The target main database is 1,600 MiB. It is generated from deterministic public
patterns, with a WAL initially around 4 MiB. This reproduces a storage scale, not
an application's schema, workload, fragmentation, data or credentials.

The user explicitly approved only the fixture per-file ceiling increase from
128 MiB to 2 GiB and the matching mincore mapping ceiling. Every other resource
and safety limit is unchanged: 0.25 CPU, aggregate worker memory 384 MiB, no swap,
8 MiB/s block reads/writes, 16 tasks; initial free memory 4 GiB, then 3 GiB; free
disk >=15 GiB; full memory PSI avg10 must remain zero; no new OOM/swap; source+WAL
residence <=16 MiB when active; WAL <=64 MiB; CPU >80% for >15 seconds stops work.
Each unit has a 900-second lifetime and the job a 20-minute timeout.

Build, fixture generation and copying/verification run sequentially under those
same limits. A gigabyte-sized WAL creation transaction would violate the 64 MiB
guard, so construction uses small fully committed DELETE-mode batches, followed
by WAL setup in the test. Only the newly generated fixture is fsynced and advised
DONTNEED between creation batches. No production file or global cache is touched.

The SQLite variant, source patch, read pacing and eviction shim are byte-identical
to the small-fixture qualification. There is no newly added destination eviction
policy to hide a large-copy cache problem. If the unchanged reader/replica exceeds
its resource limits, stop and retain the exact blocker.

A concurrent reader runs in the SAME worker cgroup (not an extra CPU/RAM budget).
It targets ten requests/second: 80% hot rows and 20% deterministic dispersed
archive lookups, with a 128 KiB SQLite pager and mmap disabled. Each returned row
is checked against its synthetic expected bytes. Record baseline (15s), copy,
and after-copy (15s) count/rate/p50/p95/p99/max, by query class. The baseline and
the hot/cold mix are a test hypothesis, not a capture of real application traffic.

Stop on any reader error, two consecutive queries >250ms, or loss of progress
for >3s. Passing the absolute threshold alone does not establish zero impact:
compare baseline and in-copy rates and latency ratios in the report. Require
at least 100 successful queries in each complete comparison period.

The external supervisor measures memory, global/worker PSI, CPU, mincore source,
WAL and replica residence plus the existing synthetic HTTP witness. It captures
partial reader and fixture measurements even on safety refusal, then stops only
its own units and removes its own synthetic directory. Fixture and qualification
units use PrivateNetwork=yes; source downloads occur only in the bounded build.

If the full copy completes, perform integrity_check, schema and generation checks,
and compare every synthetic replica row and the complete padding hash against the
fixture generator. No full source hash scan is claimed in this larger scenario.
Source main/WAL immutability and writer-concurrent snapshot behavior were measured
on the preceding small fixture; they are not silently reasserted for this scale.

`REPRESENTATIVE_FIXTURE_AND_READER_PASS` would qualify only this generic load and
sampled interval. It would not authorize production backup, application recovery,
SSH transport or inference. No real data, secret, application connection, remote
AI provider, paid runner, cache, artifact upload or scheduled job is used.
