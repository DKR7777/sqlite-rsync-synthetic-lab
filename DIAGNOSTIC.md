# Small synthetic reader: asynchronous measurements and complete stop evidence

This revision removes synchronous measurement-file writes from the reader. It runs only in the public Ubuntu 24.04 GitHub laboratory. No production access, private data, SSH, model inference, package installation or database binary download. Existing rsync and representative-copy scenarios are unchanged and are not triggered.

## Same workload and limits

Source approximately 8 MiB, 256 synthetic hot rows and four committed WAL generations. Reader: ten deterministic point queries per second, 80% hot / 20% archive; every result checked. SQLite pager 128 KiB, mmap off. Baseline 15 seconds, concurrent write of exactly 96 MiB in 64 KiB blocks logically capped at 8 MiB/s plus fsync, then 15 seconds after. Reader, writer and controller share the same cgroup.

CPU 0.25, memory 384 MiB, zero swap, 16 tasks; block read and write each 8 MiB/s. Runtime 900 seconds, stop timeout 3 seconds, supervisor lease 3 seconds. Minimum free disk 15 GiB; available RAM 4 GiB initially, 3 GiB during load. Source plus WAL resident cache 16 MiB; WAL 64 MiB. Stop on positive memory full PSI avg10, new OOM/swap out, memory max/OOM event, global CPU above 80% for 15 seconds, two reader or witness latencies above 250 ms, or SQL progression older than 3 seconds. The authorized 2 GiB per-file ceiling remains unchanged. Kernel limits and private network namespace are read back.

## Reader correction

The reader has no JSON measurement write, rename or disk fallback. It emits sequenced numeric events through the existing bounded nonblocking Unix datagram channel. The collector outside the limited cgroup computes statistics and records numeric evidence. Wrong sequence, oversized/malformed packet, sender outside the cgroup, delay above 3 seconds, silent transport or channel saturation refuses the test. Writer events cannot refresh SQL progress. The old disk-publication guard is obsolete because that file no longer exists; the same 3-second threshold is enforced on independently received SQL completions. Legacy event tracking remains available only to replay the prior diagnostic, not used by this run.

Tests perform actual in-memory SQLite reads with all Python measurement file writes forbidden, and exercise bad query results, SQL errors, unavailable telemetry, stalled SQL despite writer messages, and the complete stop-verdict conditions. Linux transport tests must pass on the runner; they are explicitly skipped on the Mac.

## Stop proof

The supervisor records the terminal systemd state separately from resource disappearance. It stores only numeric PID/thread identities with start ticks, preventing PID reuse from being mistaken for survival. Before stopping, it reads all members of this unit's cgroup and confirms KillMode=control-group, TimeoutStopSec=3, SendSIGKILL=yes. It calls systemctl stop only for the exact generated laboratory unit.

The observer checks cgroup.procs, cgroup.threads, populated state, cgroup-directory disappearance and every remembered identity. Two successive observations must show all laboratory identities gone and the cgroup absent. It retains ActiveState, SubState, Result, MainPID, exit status, stop return code and elapsed times. Empty-but-existing cgroups, unreadable observations, surviving identities and missing identities are refusals. A failed systemd unit with no remaining resources is distinguished from a successful clean stop and still fails stop qualification.

The service timeout stays at 3 seconds. Up to 2 additional seconds are available only to collect evidence; disappearance first observed beyond 3 seconds still fails the stop bound. This never grants extra runtime to the workload. Clear only this lab unit's failure marker after recording its state and confirming resources are gone. Remove only the new synthetic directory and socket; no global cache or kernel setting changes.

A pass qualifies only this small reader/telemetry workload and the observed stop. It does not qualify a representative rsync transfer, production backup/recovery, or an inference pilot. Stop behavior under an uninterruptible I/O fault remains a separate limitation unless actually exercised.
